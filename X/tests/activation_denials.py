"""Independent signed negative cases, real TLS authorization checks, and evidence from actual completed operations."""

import json, sqlite3
from cluster import ROOT, check, url
import cluster as lab
from gateway.core.activation import Node, token, govern, private, ESC
from gateway.core.canonical import digest, canonical_json
from gateway.core.identity import post, evidence
from gateway.core.limits import Closed, read
from gateway.receiver.executor import validate_command
from mesh import RemoteTools, MODERN


def deny(fn):
    try:
        fn()
    except (Closed, ValueError, KeyError):
        return
    raise AssertionError("invalid evidence accepted")


async def reject(awaitable):
    try:
        await awaitable
    except Closed:
        return
    raise AssertionError("invalid request accepted")


async def run(test):
    node = Node(ROOT / "g1")
    before = lab.receipts()
    with sqlite3.connect(ROOT / "auth/registry.db") as db:
        entries = [
            json.loads(row[0])["payload"]
            for row in db.execute("select record from history order by seq")
        ]
    op = next(e["op"] for e in entries if e["kind"] == "COMPLETE")
    b = {
        k: d
        for e in entries
        if e["op"] == op
        for k, d in e["data"].items()
        if k
        in [
            "identity",
            "intent",
            "reviewer",
            "request",
            "receipt",
            "dispatch",
            "outcome",
        ]
    }
    evidence(node, b, op)
    count = 0
    for kind, doc in b.items():
        if doc is None:
            continue
        p = doc["payload"]
        sk = private(ROOT / p["issuer"] / (node.keys[p["kid"]]["role"] + ".key"))
        for field, value in [
            ("kind", "unknown"),
            ("v", 1),
            ("alg", "none"),
            ("kid", "missing"),
            ("epoch", 2),
            ("environment", "other"),
            ("tenant", "other"),
            ("audience", "wrong"),
            ("operation_id", token()),
            ("issued_ms", True),
            ("extra", "unknown"),
            ("expires_ms", 0),
            ("issued_ms", node.now() + 3000),
        ]:
            altered = govern(sk, kind, dict(p, **{field: value}))
            deny(lambda: evidence(node, dict(b, **{kind: altered}), op))
            count += 1
        deny(
            lambda: evidence(
                node, dict(b, **{kind: dict(doc, signature="0" * 128)}), op
            )
        )
        for field in [
            "task",
            "server",
            "action",
            "principal_id",
            "call_commitment",
            "review_generation",
            "scope_revision",
            "request_digest",
            "intent_digest",
            "receipt_digest",
            "dispatch_digest",
            "deployment_digest",
            "definition_digest",
        ]:
            if field not in p:
                continue
            altered = govern(
                sk, kind, dict(p, **{field: 2 if type(p[field]) == int else token()})
            )
            deny(lambda: evidence(node, dict(b, **{kind: altered}), op))
            count += 1
    check(
        f"A2 C2 C3 C5 {count} independently signed inconsistencies and invalid signatures rejected",
        count >= 90,
    )
    async with lab.session("g1") as g:
        endpoint = url("rx") + "/v2/activations"
        for raw in [
            b'{"k":1,"k":2}',
            b"{} ",
            b"\xff",
            b"[]",
            b"a" * 16385,
            b'{"bad":NaN}',
            canonical_json(b["request"]),
        ]:
            async with g.post(
                endpoint, data=raw, headers={"Content-Type": "application/json"}
            ) as res:
                assert res.status == 403
        request = node.sign(
            "request",
            "mail",
            token(),
            node.now() + 5000,
            identity_digest=digest(b["identity"]),
            intent_digest=digest(b["intent"]),
            gateway_id="g1",
            receiver_id="mail",
            task="flow",
            call_commitment=b["identity"]["payload"]["call_commitment"],
            nonce=token(),
        )
        await reject(post(g, endpoint, request))
        await reject(
            post(
                g,
                url("auth") + "/v2/control",
                dict(verb="revoke", op=op, challenge=token(), params={}),
            )
        )
        remote = RemoteTools(g, dict(url=url("rx") + "/mcp", version=MODERN))
        await reject(remote.call_tool("send_email", {}))
        await reject(
            remote.rpc(
                "tools/call",
                dict(name="send_email", arguments={}),
                {
                    ESC: dict(
                        operation_id=op,
                        receipt_id=b["receipt"]["payload"]["receipt_id"],
                        dispatch_digest=digest(b["dispatch"]),
                        salt=token(),
                    )
                },
            )
        )
    for peer in ["client", "g1", "g2", "operator", "broker", "stranger"]:
        async with lab.session(peer) as http:
            native = RemoteTools(http, dict(url=url("mail") + "/mcp", version=MODERN))
            await reject(
                native.call_tool(
                    "send_email", dict(body="forbidden", to="sink@example.invalid")
                )
            )
    check(
        "A1 A3 A4 C2 E6 G2 receipt replay, unsigned calls, gateway alone, direct fixture routes",
        lab.receipts() == before,
    )
    args = dict(body="binding", to="sink@example.invalid")
    uid = token()
    ident = await test.origin("g1", "guard", lab.mail, args, uid)
    await reject(test.origin("g1", "guard", lab.mail, dict(args, body="other"), uid))
    for gateway, task, body in [
        ("g2", "guard", args),
        ("g1", "review", args),
        ("g1", "guard", dict(args, to="other")),
    ]:
        assert await test.send(gateway, task, lab.mail, body, ident) != "Received"
    check("E3 C4 no changed binding", lab.receipts() == before)
    assert await test.send("g1", "guard", lab.mail, args, ident) == "Received"
    assert await test.send("g1", "guard", lab.mail, args, ident) != "Received"
    check("E6 replay terminal identity", lab.receipts() == before + ["binding"])
    i = ident["identity"]["payload"]
    node.policy["deny"].append(
        ["lab", "guard", "g1", "mail", "mail", "send_email", "call"]
    )
    deny(lambda: node.allowed(i))
    node.policy["installs"].pop("g1")
    deny(lambda: node.installation(i))
    node.trust["revoked"].append(i["kid"])
    deny(lambda: node.verify(ident["identity"], "identity", "auth", i["operation_id"]))
    deny(
        lambda: validate_command(
            dict(
                test.backends["notes"],
                files={test.backends["notes"]["argv"][0]: token()},
            )
        )
    )
    path = ROOT / "g1/time.json"
    samples = read(path)
    path.unlink()
    try:
        for field, offset in [
            ("mono_ms", -61000),
            ("utc_ms", 1000),
            ("utc_ms", -1000),
            ("mono_ms", 1000),
        ]:
            doc = dict(samples[0]["payload"])
            doc[field] += offset
            test.write(path, [govern(test.sources[0], "time", doc), samples[1]])
            deny(lambda: Node(ROOT / "g1"))
    finally:
        path.unlink()
        path.symlink_to(ROOT / "time.json")
    check(
        "B1 B2 D5 H1 invalid local pins and signed time observations",
        await test.call("g2", "guard", lab.pub) == "Open Monday",
    )
    (ROOT / "mail/change").touch()
    assert await test.call("g2", "review", lab.mail, "drift") == "catalog.drift"
    (ROOT / "mail/change").unlink()
    check(
        "B3 durable hold",
        await test.call("g1", "review", lab.mail, "after") == "catalog.held",
    )
    report = await lab.admin("review", "review", digest=digest(test.snap))
    check(
        "B1 same digest review invalidates generation",
        report["state"]["generation"] == 2
        and await test.call("g1", "review", lab.mail, "stale") != "Received",
    )
    check(
        "post-denial positive",
        await test.call("g2", "guard", lab.mail, "post") == "Received"
        and lab.receipts() == before + ["binding", "post"],
    )
