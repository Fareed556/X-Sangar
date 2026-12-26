"""Protocol negative controls on both receiver revisions and installed local HTTP gateway."""

import asyncio, os, sys
from multidict import CIMultiDict
import aiohttp
from cluster import APP, ROOT, check, url
import cluster as lab
from mesh import MODERN, LEGACY, metadata, ACCEPT
from gateway.core.activation import token, ORIGIN
from gateway.core.canonical import canonical_json
from gateway.receiver.bridge import link
from gateway.core.activation import Node
from gateway.core.limits import Closed


async def run(test):
    async def healthy(label):
        check(label, await test.call("g2", "guard", lab.pub) == "Open Monday")

    await healthy("transport control")
    async with lab.session("g1") as agent:
        for version in (MODERN, LEGACY):

            def frame(name="send_email"):
                p = dict(
                    name=name,
                    arguments={"to": "sink@example.invalid", "body": "negative"},
                )
                if version == MODERN:
                    p["_meta"] = metadata(version)
                return dict(jsonrpc="2.0", id=token(), method="tools/call", params=p)

            base = {"Mcp-Protocol-Version": version, "Content-Type": "application/json"}
            if version == MODERN:
                base.update({"Mcp-Method": "tools/call", "Mcp-Name": "send_email"})
            q = frame()
            raw = canonical_json(q)
            bodies = [
                raw,
                raw[:-1],
                b"[" + raw + b"]",
                raw.replace(b'"id":', b'"id":1,"id":'),
                b"\xff",
                canonical_json(dict(q, id=None)),
                canonical_json({k: v for k, v in q.items() if k != "id"}),
                canonical_json(dict(q, method="notifications/tools/call")),
                canonical_json(dict(q, params=dict(q["params"], task={}))),
                canonical_json(frame("other")),
            ]
            cases = [(base, x, "/mcp") for x in bodies] + [
                (dict(base, **{key: value}), raw, "/mcp")
                for key, value in [
                    ("Origin", "https://example.invalid"),
                    ("Mcp-Session-Id", "stale"),
                    ("Mcp-Method", "tools/list"),
                    ("Mcp-Name", "other"),
                    ("Content-Encoding", "deflate"),
                    ("Mcp-Protocol-Version", "unknown"),
                    ("Content-Type", "text/plain"),
                ]
            ]
            cases += [
                (base, raw, p)
                for p in [
                    "/v2/activations",
                    "/mcp/",
                    "/mcp?alternate=1",
                    "/v1/tools",
                    "/",
                ]
            ]
            for header in ("Content-Type", "Mcp-Protocol-Version"):
                dup = CIMultiDict(base)
                dup.add(header, base[header])
                cases.append((dup, raw, "/mcp"))
            statuses = []
            for headers, body, path in cases:
                async with agent.post(
                    url("rx") + path, headers=headers, data=body, allow_redirects=False
                ) as reply:
                    if reply.status == 200:
                        response = await reply.json()
                        assert version == LEGACY and body == canonical_json(
                            dict(q, method="notifications/tools/call")
                        )
                        assert (
                            set(response) == {"jsonrpc", "id", "error"}
                            and response["error"]["code"] == -32601
                        )
                        statuses.append("rpc.method_not_found")
                    else:
                        statuses.append(reply.status)
            print(version, "wire decisions", statuses, flush=True)
            check(
                version + " " + str(len(cases)) + " malformed or unauthorized requests",
                all(s == "rpc.method_not_found" or 400 <= s < 500 for s in statuses)
                and not lab.receipts(),
            )
    await healthy("post-malformation control")
    # The pinned stdio receiver requires the enrolled gateway fingerprint and matching Unix peer.
    spec = test.servers["notes"]
    async with link(Node(ROOT / "reviewer"), spec) as rogue:
        try:
            await rogue.list_tools()
        except Closed:
            pass
        else:
            raise AssertionError("unenrolled socket peer")
    check("unenrolled stdio socket peer rejected", not test.notes())
    port = lab.ports["stranger"]
    bearer = token()
    env = dict(os.environ, AEGIS_HTTP_TOKEN=bearer, AEGIS_APPROVAL_KEY=test.approval)
    with (ROOT / "local-http.log").open("ab") as f:
        child = await asyncio.create_subprocess_exec(
            sys.executable,
            APP / "aegis.py",
            "serve",
            ROOT / "g1",
            "guard",
            "--port",
            str(port),
            env=env,
            cwd=ROOT / "g1",
            stdout=f,
            stderr=f,
        )
    try:
        async with asyncio.timeout(20):
            while child.returncode is None:
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    writer.close()
                    await writer.wait_closed()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(0.04)
        async with aiohttp.ClientSession() as h:
            args = {}
            origin = await test.origin("g1", "guard", lab.pub, args)
            endpoint = f"http://127.0.0.1:{port}/mcp"
            headers = {
                "Mcp-Protocol-Version": MODERN,
                "Mcp-Method": "tools/call",
                "Mcp-Name": lab.pub,
                "Accept": ACCEPT,
            }
            meta = {**metadata(MODERN), ORIGIN: origin}
            msg = dict(
                jsonrpc="2.0",
                method="tools/call",
                id=token(),
                params=dict(name=lab.pub, arguments=args, _meta=meta),
            )
            async with h.post(endpoint, json=msg, headers=headers) as r:
                assert r.status == 403
            headers["Authorization"] = "Bearer " + bearer
            async with h.post(endpoint, json=msg, headers=headers) as r:
                data = await r.json()
                check(
                    "local HTTP original bearer plus independent identity",
                    r.status == 200
                    and data["result"]["content"][0]["text"] == "Open Monday",
                )
            async with h.post(endpoint, json=msg, headers=headers) as r:
                check(
                    "local HTTP replay",
                    r.status != 200 or (await r.json())["result"]["isError"],
                )
    finally:
        if child.returncode is None:
            child.kill()
        await child.wait()
    lab.stop("auth")
    # A signed, unconsumed client identity cannot authorize while the service is down.
    await test.start("auth")
    orig = await test.origin("g1", "guard", lab.pub, {})
    lab.stop("auth")
    check(
        "missing online authority",
        await test.send("g1", "guard", lab.pub, {}, orig) != "Open Monday",
    )
    await test.start("auth")
    await healthy("post-outage control")
