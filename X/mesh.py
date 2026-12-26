"""Cluster entry point. Process working directory is its private configuration root."""

import argparse
import asyncio
import json
import os
import secrets
from contextlib import AsyncExitStack
from gateway.core.activation import ORIGIN, ESC, Node, equals
from gateway.core.identity import session, Online
from gateway.receiver.bridge import link
from contextlib import asynccontextmanager
from pathlib import Path

import mcp_types as types
from aiohttp import web

from aegis import AdmissionTimeout, ingress_request, Aegis, compile_rules, read
from gateway.core.canonical import canonical_json, digest
from gateway.core.limits import (
    INGRESS,
    MAX_PAGES,
    MAX_RESPONSE,
    MAX_SERVERS,
    MAX_SNAPSHOT,
    QUEUE,
    RPC,
    Catalog,
    integer,
    parse,
    validate_rpc,
)
from gateway.core.state import derive, tag
from gateway.proxy.naming import validate_server_name
from gateway.proxy.server import build_server, serve_stdio
from journal import Closed, atomic
from services import endpoint, require, role, run_web, serve, task_id, webclient

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
META = "io.modelcontextprotocol/"
ACCEPT = "application/json, text/event-stream"


def metadata(version):
    return {
        META + "protocolVersion": version,
        META + "clientCapabilities": {},
        META + "clientInfo": {"name": "X-Aegis", "version": "2.0.1+ar02.r2.3"},
    }


async def decode(r):
    total = 0
    buf = bytearray()
    async for block in r.content.iter_chunked(65536):
        buf.extend(block)
        total += len(block)
        require(total <= MAX_RESPONSE)
        if r.content_type == "text/event-stream":
            clean = bytes(buf).replace(b"\r\n", b"\n")
            while b"\n\n" in clean:
                frame, clean = clean.split(b"\n\n", 1)
                data = b"\n".join(
                    l[5:].lstrip() for l in frame.splitlines() if l.startswith(b"data:")
                )
                if data:
                    msg = parse(data, MAX_RESPONSE)
                    if "id" in msg:
                        return msg
            buf = bytearray(clean)
    require(r.content_type == "application/json")
    return parse(buf, MAX_RESPONSE)


class RemoteTools:
    """Stateless modern requests or a dedicated legacy session per task and server."""

    def __init__(self, http, spec, ssl=True):
        self.ssl = ssl
        self.http = http
        require(type(spec) is dict and set(spec) == {"url", "version"})
        self.url = endpoint(spec["url"])
        self.version = spec["version"]
        require(self.version in (MODERN, LEGACY))
        self.session = None
        self.ready = False

    async def rpc(self, method, params, internal=None):
        headers = {"Accept": ACCEPT}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        if method != "initialize":
            headers["MCP-Protocol-Version"] = self.version
        if self.version == MODERN:
            headers["Mcp-Method"] = method
            params = dict(params, _meta=metadata(MODERN))
            if "name" in params:
                headers["Mcp-Name"] = params["name"]
        if internal:
            params.setdefault("_meta", {}).update(internal)
        q = dict(jsonrpc="2.0", method=method, params=params)
        if not method.startswith("notifications/"):
            q["id"] = secrets.token_hex(16)
        async with self.http.post(
            self.url, json=q, headers=headers, allow_redirects=False, ssl=self.ssl
        ) as r:
            if "id" not in q:
                require(r.status == 202)
                return
            require(r.status == 200 and len(r.headers.getall("Content-Type", [])) == 1)
            msg = await decode(r)
            require(
                msg["jsonrpc"] == "2.0" and msg["id"] == q["id"] and "error" not in msg
            )
            if method == "initialize":
                self.session = r.headers.get("Mcp-Session-Id")
                require(
                    len(r.headers.getall("Mcp-Session-Id", [])) <= 1
                    and (
                        self.session is None
                        or (
                            0 < len(self.session) <= 512
                            and all(33 <= ord(c) <= 126 for c in self.session)
                        )
                    )
                )
            return msg["result"]

    async def list_tools(self):
        if not self.ready:
            if self.version == LEGACY:
                res = await self.rpc(
                    "initialize",
                    dict(
                        protocolVersion=LEGACY,
                        capabilities={},
                        clientInfo=dict(name="X-Aegis", version="2.0.1+ar02.r2.3"),
                    ),
                )
                require(res["protocolVersion"] == LEGACY)
                await self.rpc("notifications/initialized", {})
            else:
                res = await self.rpc("server/discover", {})
                require(
                    type(res["supportedVersions"]) is list
                    and MODERN in res["supportedVersions"]
                )
            self.ready = True
        tools = Catalog()
        params = {}
        for _ in range(MAX_PAGES):
            page = await self.rpc("tools/list", params)
            require(type(page["tools"]) is list)
            for item in page["tools"]:
                tools.add(types.Tool.model_validate(item))
            if page.get("nextCursor") is None:
                return list(tools.items.values())
            tools.advance(page["nextCursor"])
            params = {"cursor": page["nextCursor"]}
        raise Closed("catalog.too_many_pages")

    async def invoke_once(self, name, args, op):
        data = await self.rpc(
            "tools/call", dict(name=name, arguments=args), {"io.x-aegis/operation": op}
        )
        return types.CallToolResult.model_validate(data)

    async def call_tool(self, name, args):
        data = await self.rpc("tools/call", dict(name=name, arguments=args))
        return types.CallToolResult.model_validate(data)


class Stream:
    def __init__(self, http, url, task):
        self.http = http
        self.url = endpoint(url) + "/tx/" + task_id(task)
        key = Path("binding.key").read_bytes()
        require(key != os.getenv("AEGIS_APPROVAL_KEY", "").encode(), "key.reused")
        self.key = derive(key, "edge-binding")

    def mac(self, data):
        return tag(self.key, data)


class Distributed(Aegis):
    async def receive_state(self):
        reply = parse(await self.ws.receive_str(), MAX_SNAPSHOT)
        if isinstance(reply, dict) and set(reply) == {"abort"}:
            require(
                reply["abort"]
                in {"audit.integrity", "audit.checkpoint", "audit.unwritable"}
            )
            raise Closed(reply["abort"])
        return reply

    async def exchange(self, msg):
        async with asyncio.timeout(2 * RPC):
            await self.ws.send_str(canonical_json(msg).decode())
            reply = await self.receive_state()
            require(
                integer(reply["seq"])
                and reply["seq"]
                == self.seq + (2 if msg.get("event") == "result" else 1)
            )
            self.seq, self.j.state = reply["seq"], reply["state"]
            return reply.get("extra")

    @asynccontextmanager
    async def transaction(self):
        async with self.j.http.ws_connect(
            self.j.url, compress=0, max_msg_size=MAX_SNAPSHOT
        ) as ws:
            self.ws = ws
            async with asyncio.timeout(QUEUE + 3 * RPC):
                reply = await self.receive_state()
            self.seq, self.j.state = reply["seq"], reply["state"]
            if not self.j.state["active"]:
                await self.exchange(dict(snapshot=self.live()))
            yield
            await ws.send_json({"end": True})

    async def record(self, event, proof=None, **details):
        return await self.exchange(dict(event=event, details=details, proof=proof))


async def router(cfg, http, task, stack):
    n = Node()
    config = read(Path("servers.json"))
    require(type(config) is dict and 1 <= len(config) <= MAX_SERVERS)
    clients = {}
    for server, spec in config.items():
        require(spec["peer"] in n.policy["targets"][server]["replicas"])
        clients[validate_server_name(server)] = await stack.enter_async_context(
            link(n, spec)
        )
    obj = Distributed(
        Path.cwd(), task, Stream(http, cfg["ledger"], task), config, clients
    )
    obj.node = n
    obj.online = Online(
        n, await stack.enter_async_context(session(n, n.trust["authority"]))
    )
    return obj


async def rpc_request(req, target, *, receiver_peer=None, principal=None):
    if req.content_type != "application/json" or "origin" in req.headers:
        raise web.HTTPForbidden()
    require(
        len(req.headers.getall("Content-Type", [])) == 1
        and "Content-Encoding" not in req.headers
    )
    async with asyncio.timeout(QUEUE):
        q = validate_rpc(parse(await req.read()))
    require(q["jsonrpc"] == "2.0")
    method = q["method"]
    p = q.get("params", {})
    version = req.headers.get("Mcp-Protocol-Version", LEGACY)
    require(version in (MODERN, LEGACY))
    require(len(req.headers.getall("Mcp-Protocol-Version", [])) <= 1)
    if receiver_peer:
        require(
            req.content_length is not None
            and "Mcp-Session-Id" not in req.headers
            and not req.query_string
        )
        if version == LEGACY:
            require("Mcp-Method" not in req.headers and "Mcp-Name" not in req.headers)
    modern = version == MODERN
    if modern:
        require(
            req.headers.getall("Mcp-Method", []) == [method]
            and p["_meta"][META + "protocolVersion"] == MODERN
        )
        if method == "tools/call":
            require(req.headers.getall("Mcp-Name", []) == [p["name"]])
    elif META + "protocolVersion" in p.get("_meta", {}):
        raise web.HTTPBadRequest()
    if "id" not in q:
        require(method.startswith("notifications/"))
        return web.Response(status=202)
    require(type(q["id"]) in (int, str))
    envelope = dict(jsonrpc="2.0", id=q["id"])
    info = dict(name="X-Aegis", version="2.0.1+ar02.r2.3")
    if method == "server/discover" and modern:
        data = dict(
            supportedVersions=[MODERN],
            capabilities={"tools": {}},
            ttlMs=0,
            cacheScope="private",
        )
    elif method == "initialize" and not modern:
        data = dict(protocolVersion=LEGACY, capabilities={"tools": {}}, serverInfo=info)
    elif method == "tools/list":
        data = dict(
            tools=[
                x.model_dump(mode="json", by_alias=True, exclude_unset=True)
                for x in await target.list_tools()
            ]
        )
    elif method == "tools/call":
        require(isinstance(p["name"], str) and isinstance(p.get("arguments", {}), dict))
        meta = p.get("_meta", {})
        require(set(p) <= {"name", "arguments", "_meta"})
        if receiver_peer is not None:
            require(ESC in meta and set(meta) <= {ESC, *metadata(version)})
            result = await target.invoke(
                receiver_peer, p["name"], p.get("arguments", {}), meta[ESC]
            )
        elif principal is not None:
            require(ORIGIN in meta and set(meta) <= {ORIGIN, *metadata(version)})
            origin = meta[ORIGIN]
            equals(origin["identity"]["payload"], principal_id=principal)
            result = await target.call_tool(p["name"], p.get("arguments", {}), origin)
        else:
            result = await target.call_tool(p["name"], p.get("arguments", {}))
        data = result.model_dump(by_alias=True, mode="json", exclude_none=True)
    elif method == "ping":
        data = {}
    else:
        return web.json_response(
            dict(envelope, error=dict(code=-32601, message="Unknown method"))
        )
    if modern and not (receiver_peer and method == "tools/call"):
        data["resultType"] = "complete"
        data["_meta"] = {META + "serverInfo": info}
    return web.json_response(dict(envelope, result=data))


async def gateway(cfg, http, stack):
    routers = {task_id(t): await router(cfg, http, t, stack) for t in cfg["tasks"]}
    require(
        integer(cfg.get("max_active", 128), 1, 4096)
        and all(
            type(v) is list and v and all(isinstance(x, str) and x for x in v)
            for v in cfg["tasks"].values()
        )
    )
    activation_slots = asyncio.BoundedSemaphore(3)
    for obj in routers.values():
        obj.activation_slots = activation_slots
    cap = asyncio.Semaphore(cfg.get("max_active", 128))

    async def ingress(req):
        task = req.match_info["task"]
        if (
            task not in routers
            or role(req, cfg) not in cfg["tasks"][task]
            or len(req.headers.getall("Mcp-Protocol-Version", [])) > 1
        ):
            raise web.HTTPForbidden()
        if cap.locked():
            raise web.HTTPTooManyRequests()
        async with cap:
            try:
                async with asyncio.timeout(INGRESS):
                    handle = ingress_request.set(req)
                    try:
                        return await rpc_request(
                            req, routers[task], principal=role(req, cfg)
                        )
                    finally:
                        ingress_request.reset(handle)
            except AdmissionTimeout:
                raise web.HTTPServiceUnavailable(text="admission.timeout")
            except web.HTTPException:
                raise
            except (ValueError, TypeError, KeyError, Closed):
                raise web.HTTPBadRequest()
            except Exception:
                raise web.HTTPServiceUnavailable()

    app = web.Application(client_max_size=1024 * 1024)
    app.router.add_post("/mcp/{task}", ingress)
    await run_web(app, cfg)


async def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action",
        choices=[
            "serve",
            "inspect",
            "install",
            "review",
            "verify",
            "reconcile",
            "stdio",
        ],
    )
    parser.add_argument("task", nargs="?")
    parser.add_argument("--accept")
    args = parser.parse_args()
    cfg = read(Path("service.json"))
    if cfg["role"] in ("ledger", "witness"):
        require(args.action == "serve")
        return await serve(cfg)
    async with AsyncExitStack() as stack:
        if cfg["role"] == "gateway":
            node = Node()
            http = await stack.enter_async_context(session(node, node.trust["task"]))
        else:
            http = await stack.enter_async_context(webclient())
        if args.action == "serve":
            require(cfg["role"] == "gateway")
            return await gateway(cfg, http, stack)
        t = task_id(args.task)
        if args.action in ("review", "verify", "reconcile"):
            require(cfg["role"] == "operator")
            async with http.post(
                endpoint(cfg["ledger"]) + "/admin/" + t,
                allow_redirects=False,
                json=dict(
                    action=args.action, digest=args.accept, confirmed_head=args.accept
                ),
            ) as r:
                require(r.status == 200)
                print(await r.text())
            return
        require(cfg["role"] == "gateway" and t in cfg["tasks"])
        obj = await router(cfg, http, t, stack)
        if args.action == "stdio":
            obj.supervisor = cfg["supervisors"][t]
            require(obj.supervisor in cfg["tasks"][t])
            return await serve_stdio(build_server(obj))
        snap = await obj.snapshot()
        compile_rules(snap["policy"], obj.clients)
        if args.action == "inspect":
            print(json.dumps(dict(snapshot=snap, fingerprint=digest(snap)), indent=2))
        else:
            require(digest(snap) == args.accept)
            atomic(Path(f"approved-{t}.json"), canonical_json(snap))


def entry():
    asyncio.run(main())


if __name__ == "__main__":
    entry()
