"""Use a stopped gateway to order revocation, cancellation, expiry or worker loss."""

import asyncio, os, signal, json, sqlite3
import cluster as lab
from cluster import ROOT, check, url
from activation_faults import cut, stopped
from activation_recovery import phase
from gateway.approval.channel import pending_requests
from gateway.approval.gate import sign_decision, APPROVE
from gateway.core.activation import token, govern, Node, signed_bytes
from gateway.core.identity import post, session, Online
from gateway.core.canonical import digest, canonical_json
from gateway.core.limits import Closed
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dataclasses import asdict
from aiohttp import WSMsgType


async def failed_start(test, op, swap):
    with sqlite3.connect(ROOT / "auth/registry.db") as db:
        (receipt,) = [
            p["data"]["receipt"]
            for (r,) in db.execute("SELECT record FROM history")
            if (p := json.loads(r)["payload"])["op"] == op and p["kind"] == "ISSUED"
        ]
    n = Node(ROOT / "rx2")
    async with session(n, "auth") as http:
        online = Online(n, http)
        async with http.ws_connect(
            url("auth") + "/v2/worker", compress=0, max_msg_size=131072
        ) as channel:
            ident = await channel.receive_str()
            sk = Ed25519PrivateKey.generate()
            pub = sk.public_key().public_bytes_raw().hex()
            nonce = token()
            _, spent = await online.ask(
                "consume",
                op,
                "CONSUMED",
                ws=channel,
                challenge=digest([pub, nonce, ident]),
                public=pub,
                nonce=nonce,
                receipt_digest=digest(receipt),
            )
            challenge = token()
            proof = (
                (Ed25519PrivateKey.generate() if swap else sk)
                .sign(signed_bytes("worker", [digest(spent), op, challenge]))
                .hex()
            )
            msg = dict(
                verb="start", op=op, challenge=challenge, params={"proof": proof}
            )
            if swap:
                await channel.send_bytes(canonical_json(msg))
                assert (await channel.receive()).type == WSMsgType.CLOSE
        async with http.ws_connect(url("auth") + "/v2/worker", compress=0) as other:
            await other.receive_str()
            await other.send_bytes(canonical_json(msg))
            assert (await other.receive()).type == WSMsgType.CLOSE
        try:
            await post(http, url("auth") + "/v2/control", msg)
        except Closed:
            pass
        else:
            raise AssertionError("accepted worker proof out of channel")
        assert phase(op)[-1] == "CONSUMED"


async def run(test):
    check("window positive", await test.call("g2", "guard", lab.pub) == "Open Monday")
    for j, point in enumerate(
        [
            "PREPARED",
            "REQUESTED",
            "ISSUED",
            "VERIFIED",
            "ARMED",
            "ARMED",
            "ARMED",
            "ARMED",
        ]
    ):
        t = "cut" + str(j)
        await cut(test, "g1", point)
        args = dict(body=t, to="sink@example.invalid")
        origin = await test.origin("g1", t, lab.mail, args)
        op = origin["identity"]["payload"]["operation_id"]
        active = asyncio.create_task(test.send("g1", t, lab.mail, args, origin))
        await stopped("g1")
        if j < 5:
            async with lab.session("admin") as admin:
                doc = govern(
                    test.policy_key,
                    "revoke",
                    dict(
                        environment="lab",
                        tenant="lab",
                        epoch=1,
                        subject=t,
                        serial=j + 1,
                    ),
                )
                reply = await post(
                    admin,
                    url("auth") + "/v2/control",
                    dict(verb="revoke", op=op, challenge=token(), params=doc),
                )
                assert reply == dict(revocation=j + 1)
            label = "revoked before next transition " + point
        elif j == 5:
            await asyncio.sleep(15.1)
            label = "expired ARMED"
        else:
            await failed_start(test, op, j == 6)
            label = "worker key substitution" if j == 6 else "worker connection lost"
        os.kill(lab.children["g1"].pid, signal.SIGCONT)
        assert await active != "Received"
        trace = phase(op)
        check(
            label,
            "STARTING" not in trace
            and not lab.receipts()
            and trace.count("CONSUMED") == int(j >= 6),
        )
    lab.stop("g1")
    await test.start("g1")
    t = "cut9"
    args = {"value": "unsigned"}
    ident = await test.origin("g1", t, "notes__write", args)
    active = asyncio.create_task(test.send("g1", t, "notes__write", args, ident))
    queue = ROOT / "g1/queue" / t
    async with asyncio.timeout(10):
        while not (reqs := pending_requests(queue)):
            await asyncio.sleep(0.02)
    req = reqs[0]
    # Valid original grant only. No access to reviewer-only signing key.
    old = sign_decision(test.approval.encode(), req, APPROVE)
    test.write(queue / "decisions" / (req.request_id + ".json"), asdict(old))
    assert await active != "1"
    state = (await lab.admin(t, "verify"))["state"]
    check(
        "B5 original grant alone fails",
        not test.notes()
        and state["total_calls"] == 0
        and state["approval_requests"] == 1,
    )
    check(
        "post-window positive",
        await test.call("g2", "guard", lab.mail, "post") == "Received"
        and lab.receipts() == ["post"],
    )
