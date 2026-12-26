"""AR-02 transport and shared independent evidence checks."""

import asyncio, hashlib, ssl, time
from contextlib import asynccontextmanager
import aiohttp
from gateway.core.canonical import canonical_json, digest
from gateway.core.activation import exact, wire, token, equals
from gateway.core.limits import require, hex_id


def caller(req, node):
    cert = req.transport.get_extra_info("ssl_object").getpeercert(binary_form=True)
    peer = node.trust["tls"][hashlib.sha256(cert).hexdigest()]
    require(peer in node.cfg["peers"], "ar.peer")
    return peer


def tls(node, peer=None):
    ctx = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER if peer is None else ssl.PROTOCOL_TLS_CLIENT
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(node.root / "cert.pem", node.root / "key.pem")
    if peer is None:
        ctx.load_verify_locations(node.root / "ca.pem")
    else:
        pem = (node.root / "peers" / (peer + ".pem")).read_text()
        fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        require(node.trust["tls"][fp] == peer, "ar.tls")
        ctx.load_verify_locations(cadata=pem)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


@asynccontextmanager
async def session(node, peer):
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=tls(node, peer)),
        timeout=aiohttp.ClientTimeout(total=10, connect=3),
        cookie_jar=aiohttp.DummyCookieJar(),
        trust_env=False,
        auto_decompress=False,
    ) as http:
        yield http


async def post(http, url, body, ssl=True):
    require(url.startswith("https://"))
    async with http.post(
        url,
        ssl=ssl,
        data=canonical_json(body),
        headers={"Content-Type": "application/json"},
        allow_redirects=False,
    ) as r:
        require(
            r.status == 200
            and r.content_type == "application/json"
            and r.content_length
            and r.content_length <= 131072,
            "ar.unavailable",
        )
        return wire(await r.read(), 131072)


def hd(d):
    return digest(d) if d is not None else None


def references(b):
    # The wire has no null pre-intent or pre-request field. Bind the precursor
    # stages to the registered identity with distinct domains.
    return {
        k + "_digest": digest(b[k])
        if k in b
        else digest(["pre-" + k, b["identity"]])
        if k in ("intent", "request")
        else None
        for k in ("intent", "request", "receipt", "dispatch")
    }


def evidence(node, b, op):
    """Never infer authorization from an authority response without verifying its evidence."""
    auth = node.trust["authority"]
    i = node.verify(b["identity"], "identity", auth, op)
    t = node.allowed(i)
    if "intent" not in b:
        return i
    p = node.verify(b["intent"], "intent", auth, op, node.trust["task"])
    equals(
        p,
        identity_digest=digest(b["identity"]),
        install_digest=node.installation(i),
        review_digest=node.policy["review"],
        review_generation=node.policy["generation"],
        definition_digest=t["tools"][i["tool"]]["definition"],
        scope_revision=node.policy["revision"],
        backend_id=t["backend_id"],
        deployment_digest=t["deployment_digest"],
        **{
            k: i[k]
            for k in (
                "principal_id",
                "task",
                "gateway_id",
                "receiver_id",
                "server",
                "tool",
                "action",
                "call_commitment",
            )
        },
    )
    require(not t["tools"][i["tool"]]["approval"] or p["approval_required"])
    if p["approval_required"]:
        r = node.verify(b["reviewer"], "reviewer", auth, op)
        equals(
            r,
            decision="approve",
            identity_digest=p["identity_digest"],
            review_generation=p["review_generation"],
            definition_digest=p["definition_digest"],
            call_commitment=p["call_commitment"],
        )
        equals(p, reviewer_digest=digest(b["reviewer"]))
        require(p["expires_ms"] <= r["expires_ms"])
    else:
        require(p["reviewer_digest"] is None and b.get("reviewer") is None)
    require(p["expires_ms"] <= i["expires_ms"])
    equals(p, checkpoint_digest=digest([i["task"], p["task_seq"], p["task_head"]]))
    if "request" not in b:
        return i
    q = node.verify(b["request"], "request", i["receiver_id"], op, i["gateway_id"])
    equals(
        q,
        intent_digest=digest(b["intent"]),
        identity_digest=p["identity_digest"],
        **{k: i[k] for k in ("task", "gateway_id", "receiver_id", "call_commitment")},
    )
    require(q["expires_ms"] <= p["expires_ms"])
    if "receipt" not in b:
        return i
    r = node.verify(b["receipt"], "receipt", i["gateway_id"], op)
    require(r["issuer"] in t["replicas"])
    equals(
        r,
        replica_id=r["issuer"],
        decision="allow",
        request_digest=digest(b["request"]),
        intent_digest=q["intent_digest"],
        nonce=q["nonce"],
        review_generation=p["review_generation"],
        scope_revision=p["scope_revision"],
        task=i["task"],
        receiver_id=i["receiver_id"],
        gateway_id=i["gateway_id"],
    )
    require(r["expires_ms"] <= q["expires_ms"])
    if "dispatch" in b:
        d = node.verify(
            b["dispatch"], "dispatch", i["receiver_id"], op, node.trust["task"]
        )
        equals(
            d,
            task=i["task"],
            receiver_id=i["receiver_id"],
            gateway_id=i["gateway_id"],
            intent_digest=q["intent_digest"],
            receipt_digest=digest(b["receipt"]),
            request_digest=r["request_digest"],
            approval_spend_digest=p["reviewer_digest"],
        )
        equals(d, checkpoint_digest=digest([i["task"], d["task_seq"], d["task_head"]]))
        require(d["expires_ms"] <= r["expires_ms"] and d["task_seq"] > p["task_seq"])
    if "outcome" in b:
        require("dispatch" in b)
        o = node.verify(b["outcome"], "outcome", node.trust["task"], op)
        require(
            o["issuer"] in t["replicas"]
            and o["status"] in ("success", "error")
            and hex_id(o["result_digest"])
        )
        equals(
            o,
            task=i["task"],
            replica_id=o["issuer"],
            receiver_id=i["receiver_id"],
            backend_operation_id=op,
            dispatch_digest=digest(b["dispatch"]),
            receipt_digest=digest(b["receipt"]),
        )
    return i


class Online:
    def __init__(self, node, http):
        self.node, self.http = node, http
        self.url = node.trust["urls"][node.trust["authority"]]

    async def cancel(self, active, task):
        n = self.node
        op = active["operation_id"]
        challenge = token()
        msg = dict(
            verb="cancel",
            op=op,
            challenge=challenge,
            params=dict(task=task, identity_digest=active["identity_digest"]),
        )
        reply = await post(self.http, self.url + "/v2/control", msg)
        d = n.verify(reply, "decision", n.name, op, n.trust["authority"])
        equals(
            d,
            phase="CANCELLED",
            challenge=challenge,
            decision="allow",
            reason_code="cancel",
            requester_id=n.name,
            registry_seq=n.trust["version"],
        )

    async def ask(
        self, verb, op, state, *, challenge=None, ws=None, available=(), **params
    ):
        n = self.node
        challenge = challenge or token()
        msg = dict(verb=verb, op=op, challenge=challenge, params=params)
        start = time.monotonic()
        if ws is None:
            reply = await post(self.http, self.url + "/v2/control", msg)
        else:
            async with asyncio.timeout(3):
                await ws.send_bytes(canonical_json(msg))
                reply = wire(await ws.receive_bytes(), 131072)
        require(time.monotonic() - start < 1.5, "ar.stale")
        exact(reply, "evidence decision")
        b = reply["evidence"]
        d = n.verify(reply["decision"], "decision", n.name, op, n.trust["authority"])
        require(d["phase"] in (state, *available) and n.now() - d["issued_ms"] < 1500)
        equals(
            d,
            challenge=challenge,
            requester_id=n.name,
            decision="allow",
            reason_code=verb,
            review_generation=n.policy["generation"],
            scope_revision=n.policy["revision"],
            registry_seq=n.trust["version"],
            **references(b),
        )
        evidence(n, b, op)
        return b, d


async def broker(node, online, client, request):
    exact(request, "client_request_id gateway_id task server tool arguments")
    require(hex_id(request["client_request_id"]))
    op, salt = token(), token()
    from gateway.core.activation import commitment

    scope = {
        k: request[k]
        for k in ("client_request_id", "gateway_id", "task", "server", "tool")
    }
    scope.update(
        principal_id=node.cfg["principals"][client],
        authentication_event_id=token(),
        action="call",
        receiver_id=node.policy["targets"][request["server"]]["receiver_id"],
    )
    scope["call_commitment"] = commitment(
        salt,
        node.trust["tenant"],
        request["task"],
        request["server"],
        request["tool"],
        request["arguments"],
    )
    doc = node.sign(
        "identity", node.trust["authority"], op, node.now() + 350000, **scope
    )
    b, _ = await online.ask("register", op, "REGISTERED", identity=doc)
    require(b["identity"] == doc)
    return dict(identity=doc, salt=salt)
