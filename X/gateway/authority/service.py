"""Serialized AR-02 registry. Only an authenticated actor may request its own transition."""

import asyncio, time
from aiohttp import web, WSMsgType
from gateway.core.activation import (
    exact,
    wire,
    token,
    equals,
    govern,
    verified,
    verify_raw,
    signed_bytes,
)
from gateway.core.identity import caller, evidence, references
from gateway.core.canonical import canonical_json, digest
from gateway.core.limits import require, hex_id, Closed

PUBLIC = ("identity", "intent", "reviewer", "request", "receipt", "dispatch", "outcome")
READ = {
    "lookup": "REGISTERED",
    "inspect": "REQUESTED",
    "verified": "ISSUED",
    "check": "ARMED",
    "result": "OUTCOME",
    "release": "COMPLETE",
}
CHAIN = {
    "register": (None, "REGISTERED"),
    "prepare": ("REGISTERED", "PREPARED"),
    "attempt": ("PREPARED", "REQUESTED"),
    "issue": ("REQUESTED", "ISSUED"),
    "arm": ("ISSUED", "ARMED"),
    "consume": ("ARMED", "CONSUMED"),
    "start": ("CONSUMED", "STARTING"),
    "finish": ("STARTING", "OUTCOME"),
    "complete": ("OUTCOME", "COMPLETE"),
}


class Authority:
    def __init__(self, store):
        self.store = store
        self.node = store.node
        self.deadlines = {}

    def current(self, b, op):
        i = evidence(self.node, b, op)
        subjects = {
            i["principal_id"],
            i["gateway_id"],
            i["task"],
            i["receiver_id"],
            i["server"],
            i["tool"],
        }
        for doc in b.values():
            if doc is not None:
                subjects.update((doc["payload"]["issuer"], doc["payload"]["kid"]))
        subjects.update(
            (
                self.node.allowed(i)["backend_id"],
                i["action"],
                op,
                self.node.name,
                self.node.cfg["signers"]["authority"],
            )
        )
        subjects.add(
            digest(
                [
                    i[k]
                    for k in (
                        "principal_id",
                        "task",
                        "gateway_id",
                        "receiver_id",
                        "server",
                        "tool",
                        "action",
                    )
                ]
            )
        )
        require(not subjects.intersection(self.store.disabled), "ar.revoked")
        return i

    async def handle(self, peer, msg, channel=None):
        s = self.store
        async with s.lock:
            s.clean()
            try:
                return await self.decide(peer, msg, channel)
            except Exception as ex:
                if not s.broken:
                    code = str(ex) if isinstance(ex, Closed) else "invalid"
                    await s.append(
                        "reject", "", dict(actor=peer, request=digest(msg), reason=code)
                    )
                raise

    async def decide(self, peer, msg, channel):
        n, s = self.node, self.store
        exact(msg, "verb op challenge params")
        op, v, c, a = msg["op"], msg["verb"], msg["challenge"], msg["params"]
        require(hex_id(op) and hex_id(c) and type(a) is dict)
        if v == "status":
            require(peer == n.trust["admin"])
            exact(a, "")
            rec = s.records[op]
            phase = rec["phase"]
            uncertain = phase in ("CONSUMED", "STARTING", "OUTCOME")
            await s.anchor()
            return govern(
                s.sk,
                "status",
                dict(
                    **n.domain(),
                    operation_id=op,
                    challenge=c,
                    registry_seq=s.n,
                    registry_head=s.head,
                    phase=phase,
                    disposition="IN_DOUBT"
                    if uncertain
                    else "TERMINAL"
                    if phase in ("COMPLETE", "CANCELLED")
                    else "UNRESOLVED",
                    evidence_digest=digest(rec["data"]),
                ),
            )
        if v == "revoke":
            require(peer == n.trust["admin"])
            doc = verified(n.trust["policy_key"], "revoke", a)
            exact(doc, "environment tenant epoch subject serial")
            equals(doc, **n.domain(), serial=s.rev + 1)
            require(
                type(doc["serial"]) is int
                and type(doc["subject"]) is str
                and len(doc["subject"]) <= 128
            )
            await s.append("revoke", op, doc)
            return {"revocation": s.rev}
        require(peer not in s.disabled)
        rec = s.records.get(op, {})
        phase = rec.get("phase")
        data = rec.get("data", {})
        b = {k: data[k] for k in PUBLIC if k in data}
        if v == "cancel":
            require(
                peer == n.trust["task"]
                and phase
                in (
                    "REGISTERED",
                    "PREPARED",
                    "REQUESTED",
                    "ISSUED",
                    "ARMED",
                    "CANCELLED",
                )
            )
            exact(a, "task identity_digest")
            equals(b["identity"]["payload"], task=a["task"])
            equals(a, identity_digest=digest(b["identity"]))
            if phase != "CANCELLED":
                await s.append("CANCELLED", op, {"cancel": a})
            else:
                await s.anchor()
            return n.sign(
                "decision",
                peer,
                op,
                n.now() + 2000,
                decision="allow",
                reason_code="cancel",
                phase="CANCELLED",
                challenge=c,
                requester_id=peer,
                decision_id=token(),
                scope_revision=n.policy["revision"],
                review_generation=n.policy["generation"],
                registry_seq=n.trust["version"],
                commit_seq=s.n,
                checkpoint_digest=s.head,
                **references(b),
            )
        if rec:
            # A registry restart never renews a previously outstanding operation.
            require(rec["first"] > s.startup_n, "ar.restart")
            i = self.current(b, op)
        elif v == "register":
            i = self.current({"identity": a["identity"]}, op)
        else:
            raise Closed("ar.unknown")
        target = n.allowed(i)
        gateway = i["gateway_id"]
        task = n.trust["task"]
        receiver = peer in target["replicas"]
        allowed = {
            "lookup": peer in (task, gateway),
            "inspect": receiver,
            "verified": peer in (task, gateway),
            "check": receiver or peer == gateway,
            "result": peer == task,
            "release": peer == gateway,
        }
        if v in READ:
            require(not a and allowed[v])
            require(
                phase == READ[v] or v == "inspect" and phase == "ISSUED", "ar.phase"
            )
            if v == "inspect" and phase == "ISSUED":
                await s.append(
                    "reject",
                    "",
                    dict(actor=peer, reason="receipt_lookup", request=digest(msg)),
                )
            else:
                await s.anchor()
        else:
            prev, next_phase = CHAIN[v]
            retry = v == "issue" and phase == "ISSUED"
            require(phase == prev or retry, "ar.phase")
            unique = []
            delta = {}
            if v == "register":
                exact(a, "identity")
                require(peer == i["issuer"])
                unique = [
                    "client/" + i["principal_id"] + "/" + i["client_request_id"],
                    "auth/" + i["authentication_event_id"],
                ]
                delta = a
            elif v == "prepare":
                require(peer == task)
                exact(a, "intent reviewer")
                delta = a
                if a["reviewer"]:
                    unique = [
                        "grant/" + a["reviewer"]["payload"]["approval_request_id"]
                    ]
            elif v == "attempt":
                require(peer == gateway)
                exact(a, "request")
                unique = ["nonce/" + gateway + "/" + a["request"]["payload"]["nonce"]]
                delta = a
            elif v == "issue":
                require(receiver)
                exact(a, "receipt")
                if retry:
                    require(a["receipt"] == b["receipt"], "ar.conflict")
                else:
                    r = a["receipt"]["payload"]
                    require(
                        peer == r["issuer"]
                        and r["issue_decision_id"] == data["precheck"],
                        "ar.replica",
                    )
                    unique = ["receipt/" + r["receipt_id"]]
                    delta = a
            elif v == "arm":
                require(peer == task)
                exact(a, "dispatch")
                delta = a
            elif v == "consume":
                require(receiver and channel and not channel.get("spent"))
                exact(a, "public nonce receipt_digest")
                equals(a, receipt_digest=digest(b["receipt"]))
                require(
                    hex_id(a["public"])
                    and hex_id(a["nonce"])
                    and c == digest([a["public"], a["nonce"], channel["id"]])
                )
                channel["spent"] = op
                delta = dict(
                    worker=peer,
                    channel=channel["id"],
                    public=a["public"],
                    consume=token(),
                    challenge=c,
                )
            elif v == "start":
                require(
                    receiver
                    and channel
                    and channel.get("spent") == op
                    and data["worker"] == peer
                    and channel["id"] == data["channel"]
                )
                exact(a, "proof")
                verify_raw(
                    data["public"],
                    a["proof"],
                    signed_bytes("worker", [channel["consume_digest"], op, c]),
                )
                delta = dict(start=token())
            elif v == "finish":
                require(receiver and data["worker"] == peer)
                exact(a, "outcome")
                equals(
                    a["outcome"]["payload"],
                    issuer=peer,
                    consume_decision_id=data["consume"],
                    start_decision_id=data["start"],
                )
                delta = a
            elif v == "complete":
                require(peer == task)
                exact(a, "sealed_head outcome_digest")
                require(
                    hex_id(a["sealed_head"])
                    and a["outcome_digest"] == digest(b["outcome"])
                )
                delta = a
            b.update({k: val for k, val in delta.items() if k in PUBLIC})
            self.current(b, op)
            if v == "attempt":
                delta = dict(delta, precheck=token())
            if v == "prepare":
                p = b["intent"]["payload"]
                self.deadlines[op] = time.monotonic() + min(
                    15, (p["expires_ms"] - n.now() - 500) / 1000
                )
            if "intent" in b:
                require(time.monotonic() < self.deadlines[op], "ar.expired")
            if retry:
                await s.append(
                    "reject",
                    "",
                    dict(actor=peer, reason="duplicate", request=digest(msg)),
                )
            else:
                await s.append(next_phase, op, delta, unique)
            phase = next_phase
            data = s.records[op]["data"]
        s.clean()
        self.current(b, op)
        if "intent" in b:
            require(time.monotonic() < self.deadlines[op], "ar.expired")
        did = (
            data.get(v, token())
            if v in ("consume", "start")
            else data["precheck"]
            if v == "inspect"
            else token()
        )
        until = min(
            n.now() + 2000, *(d["payload"]["expires_ms"] for d in b.values() if d)
        )
        decision = n.sign(
            "decision",
            peer,
            op,
            until,
            decision="allow",
            reason_code=v,
            phase=phase,
            challenge=c,
            requester_id=peer,
            decision_id=did,
            scope_revision=n.policy["revision"],
            review_generation=n.policy["generation"],
            registry_seq=n.trust["version"],
            commit_seq=s.n,
            checkpoint_digest=s.head,
            **references(b),
        )
        if v == "consume":
            channel["consume_digest"] = digest(decision["payload"])
        return dict(evidence=b, decision=decision)

    def app(self):
        async def control(req):
            try:
                peer = caller(req, self.node)
                require(
                    req.content_type == "application/json"
                    and "Content-Encoding" not in req.headers
                )
                msg = wire(await req.read(), 65536)
                return web.Response(
                    body=canonical_json(await self.handle(peer, msg)),
                    content_type="application/json",
                )
            except Exception:
                raise web.HTTPForbidden()

        async def worker(req):
            peer = caller(req, self.node)
            ws = web.WebSocketResponse(compress=False, max_msg_size=16384)
            await ws.prepare(req)
            channel = {"id": token()}
            try:
                async with asyncio.timeout(15):
                    await ws.send_str(channel["id"])
                    for verb in ("consume", "start"):
                        f = await ws.receive()
                        require(f.type == WSMsgType.BINARY)
                        msg = wire(f.data)
                        require(msg["verb"] == verb)
                        await ws.send_bytes(
                            canonical_json(await self.handle(peer, msg, channel))
                        )
            except Exception:
                await ws.close(code=1011)
            return ws

        app = web.Application(client_max_size=65536)
        app.router.add_post("/v2/control", control)
        app.router.add_get("/v2/worker", worker)
        return app
