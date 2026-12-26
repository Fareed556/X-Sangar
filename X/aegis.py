"""X-Aegis, one trusted task per MCP endpoint."""

import argparse
import asyncio
import hmac
import json
import os
import re
import time
import logging
from contextvars import ContextVar
from contextlib import asynccontextmanager
from pathlib import Path

import mcp_types as types

from gateway.approval.channel import (
    FileChannel,
    cleanup,
    pending_requests,
    record_decision,
)
from gateway.approval.gate import APPROVE, DENY, ApprovalGate, commitment
from gateway.core.canonical import call_hash, canonical_json, detach, digest
from gateway.core.decision import decide
from gateway.core.limits import (
    ADMISSION_WAIT,
    CATALOG,
    CATALOG_ALL,
    INGRESS,
    MAX_BODY,
    MAX_SERVERS,
    MAX_SNAPSHOT,
    MAX_TOOLS,
    MAX_TTL,
    QUEUE,
    TRANSACTION,
    Catalog,
    Clock,
    parse,
    read,
    require,
    validate_rpc,
)
from gateway.core.model import ToolCall, Verdict
from gateway.core.state import compile_rules, project, session
from gateway.proxy.naming import expose, resolve
from journal import AuditFault, Closed, Journal, atomic


def validate_arguments(schema, args):
    # Never resolve schema references over the network.
    from jsonschema import Draft202012Validator
    from referencing import Registry

    try:
        validator = Draft202012Validator(schema, registry=Registry())
        require(validator.is_valid(args), "input.schema")
    except Exception as exc:
        raise Closed("input.schema") from exc


def secret(name):
    key = os.environ[name].encode()
    if len(key) < 32:
        raise Closed("key.invalid")
    return key


def error(code):
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=code)], is_error=True
    )


# HTTP ingress can detect loss of the caller while queued. A context-local
# reference avoids mixing simultaneous callers sharing one task router.
ingress_request = ContextVar("ingress_request", default=None)
log = logging.getLogger("aegis.admission")


class AdmissionTimeout(TimeoutError):
    """Queue exhaustion before any security state was acquired."""


class Aegis:
    def __init__(self, base, task, journal, config, clients):
        self.base, self.task, self.j = base, task, journal
        self.clients, self.config = clients, config
        self.queue = base / "queue" / task
        self.lock = asyncio.Lock()
        self.activation_slots = asyncio.BoundedSemaphore(1)
        self.clock = Clock()
        cleanup(self.queue)

    @asynccontextmanager
    async def admitted(self):
        started = time.monotonic()
        try:
            async with asyncio.timeout(ADMISSION_WAIT):
                await self.lock.acquire()
        except TimeoutError as exc:
            log.warning(
                "admission.timeout wait_ms=%d", int((time.monotonic() - started) * 1000)
            )
            raise AdmissionTimeout from exc
        try:
            elapsed = time.monotonic() - started
            if elapsed >= ADMISSION_WAIT:
                raise AdmissionTimeout
            if elapsed >= 1:
                log.warning("admission.wait wait_ms=%d", int(elapsed * 1000))
            req = ingress_request.get()
            if req is not None and (
                req.transport is None or req.transport.is_closing()
            ):
                raise ConnectionAbortedError("admission.disconnected")
            async with asyncio.timeout(TRANSACTION):
                yield
        finally:
            self.lock.release()

    @asynccontextmanager
    async def transaction(self):
        with self.j.transaction():
            require(not self.j.state["pending"], "dispatch.unresolved")
            if p := self.j.state["approval"]:
                self.j.append("abandoned", request_id=p["request_id"])
            yield

    async def record(self, event, **details):
        self.j.append(event, **details)

    async def catalog(self, server):
        async with asyncio.timeout(CATALOG):
            items = await self.clients[server].list_tools()
        bounded = Catalog()
        for tool in items:
            bounded.add(tool)
        return {
            name: tool.model_dump(mode="json", by_alias=True, exclude_unset=True)
            for name, tool in bounded.items.items()
        }

    async def snapshot(self):
        require(0 < len(self.clients) <= MAX_SERVERS, "catalog.limit")
        async with asyncio.timeout(CATALOG_ALL):
            snap = dict(
                config=self.config, policy=read(self.base / "policy.json"), catalogs={}
            )
            for server in self.clients:
                snap["catalogs"][server] = await self.catalog(server)
                require(
                    sum(map(len, snap["catalogs"].values())) <= MAX_TOOLS
                    and len(canonical_json(snap)) <= MAX_SNAPSHOT,
                    "catalog.limit",
                )
            project(snap, digest(snap))
            from jsonschema import Draft202012Validator

            for definitions in snap["catalogs"].values():
                for tool in definitions.values():
                    Draft202012Validator.check_schema(tool["inputSchema"])
            return snap

    def live(self):
        try:
            doc = read(self.base / ("approved-" + self.task + ".json"))
            if digest(doc) != self.j.state["review"]:
                raise Closed("review.required")
            config = read(self.base / "servers.json")
            if (
                digest(config) != digest(self.config)
                or digest(config) != digest(doc["config"])
                or digest(read(self.base / "policy.json")) != digest(doc["policy"])
            ):
                raise Closed("policy.changed")
            return doc
        except (OSError, ValueError):
            raise Closed("policy.unavailable")

    async def checked(self, server, doc):
        if server in self.j.state["held"]:
            raise Closed("catalog.held")
        tools = await self.catalog(server)
        if digest(tools) != digest(doc["catalogs"][server]):
            await self.record("catalog.drift", server=server, observed=digest(tools))
            raise Closed("catalog.drift")
        return tools

    async def list_tools(self):
        async with self.admitted():
            async with self.transaction(), asyncio.timeout(CATALOG_ALL):
                doc = self.live()
                policy = compile_rules(doc["policy"], self.clients)
                result = []
                for s in self.clients:
                    try:
                        tools = await self.checked(s, doc)
                    except Closed as ex:
                        if str(ex) in ("catalog.drift", "catalog.held"):
                            continue
                        raise
                    for name, obj in tools.items():
                        if name in policy.servers[s].tools:
                            result.append(
                                types.Tool.model_validate(
                                    dict(obj, name=expose(s, name))
                                )
                            )
                self.live()
                await self.record("listed", count=len(result))
                return result

    async def call_tool(self, name, arguments, origin=None):
        async with self.admitted():
            try:
                async with self.transaction():
                    try:
                        require(
                            isinstance(name, str)
                            and 0 < len(name) <= 162
                            and type(arguments) is dict
                            and len(canonical_json(arguments)) <= MAX_BODY,
                            "input.invalid",
                        )
                        return await self.execute(name, detach(arguments), origin)
                    except Closed as ex:
                        if str(ex) in {
                            "audit.integrity",
                            "audit.checkpoint",
                            "audit.unwritable",
                        }:
                            # The writer has already aborted. Do not write again on a dead stream.
                            raise
                        if not self.j.state["pending"]:
                            await self.record(
                                "denied", reason=str(ex), name_hash=digest(name)
                            )
                        return error(str(ex))
            except Closed as ex:
                return error(str(ex))
            except AuditFault:
                return error("audit.unwritable")
            except Exception:
                return error("dependency.failure")

    async def execute(self, name, args, origin=None):
        doc = self.live()
        server, tool = resolve(name) or ("", "")
        policy = compile_rules(doc["policy"], self.clients)
        if server not in self.clients or tool not in policy.servers[server].tools:
            raise Closed("policy.unlabeled_or_unknown")
        live = await self.checked(server, doc)
        if tool not in live:
            raise Closed("catalog.missing")
        state = session(self.j.state)
        decision = decide(policy, state, ToolCall(server, tool, args), pinned=True)
        if "flow.sensitive_to_sink" in decision.reasons:
            raise Closed("flow.sensitive_to_sink")
        if decision.verdict == Verdict.DENY:
            raise Closed(decision.reasons[0])
        definition = digest([self.j.state["review"], live[tool]])

        def fingerprint():
            return call_hash(self.task, server, tool, args, definition)

        validate_arguments(live[tool]["inputSchema"], args)
        from gateway.core.edge import Call

        require(origin is not None and hasattr(self, "online"), "ar.required")
        activation = Call(self, origin, server, tool, args)
        grant = proof = reviewer = None
        binding = self.j.mac(fingerprint())
        start = time.monotonic()
        if decision.verdict == Verdict.REQUIRE_APPROVAL:
            raw = os.getenv("AEGIS_TTL", "60")
            require(
                re.fullmatch("[1-9][0-9]{0,2}", raw) and int(raw) <= MAX_TTL,
                "approval.ttl",
            )
            ttl = int(raw)
            key = secret("AEGIS_APPROVAL_KEY")
            gate = ApprovalGate(
                FileChannel(self.queue),
                key,
                ttl_seconds=ttl,
                clock=lambda: self.clock.now() / 1e9,
            )

            async def reserve(request):
                await self.record(
                    "pending",
                    tool=name,
                    binding=binding,
                    request_id=request.request_id,
                    created_at=request.created_at,
                    expires_at=request.expires_at,
                    commitment=commitment(key, request.call_hash),
                )

            outcome = await gate.authorise(
                session_id=self.task,
                server=server,
                tool=tool,
                arguments=args,
                definition_hash=definition,
                reasons=decision.reasons,
                execution_hash=fingerprint,
                reserve=reserve,
                context=activation.context,
            )
            if not outcome.granted:
                raise Closed(outcome.reason)
            grant = outcome.request_id
            proof = outcome.grant.signature
            reviewer = outcome.grant.reviewer
            await self.checked(server, doc)

        def fresh():
            if grant:
                require(
                    time.monotonic() - start < ttl
                    and self.clock.now() / 1e9 < outcome.grant.expires_at,
                    "approval.expired",
                )

        # Bound contention before starting the short-lived signed exchange.
        # Human review never holds a slot. This is not a cross-host lock.
        started = time.monotonic()
        try:
            async with asyncio.timeout(QUEUE):
                await self.activation_slots.acquire()
        except TimeoutError as exc:
            raise Closed("admission.capacity") from exc
        try:
            waited = time.monotonic() - started
            require(waited < QUEUE, "admission.capacity")
            req = ingress_request.get()
            require(
                req is None or (req.transport is not None and not req.transport.is_closing()),
                "admission.disconnected",
            )
            self.live()
            fresh()
            if waited >= 0.1:
                await self.checked(server, doc)
                fresh()
            return await activation.run(name, binding, grant, proof, reviewer, fresh, doc)
        finally:
            self.activation_slots.release()


async def http(server, port):
    import uvicorn
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from starlette.requests import Request
    from starlette.responses import Response

    manager = StreamableHTTPSessionManager(
        app=server, stateless=True, json_response=True
    )
    token = b"Bearer " + secret("AEGIS_HTTP_TOKEN")

    async def app(scope, receive, send):
        req = Request(scope, receive)
        auth = req.headers.getlist("authorization")
        if (
            scope["path"] != "/mcp"
            or "origin" in req.headers
            or req.headers.getlist("host") != [f"127.0.0.1:{port}"]
            or len(auth) != 1
            or not hmac.compare_digest(auth[0].encode(), token)
        ):
            await Response(status_code=403)(scope, receive, send)
            return
        if scope["method"] == "POST":
            if (
                len(req.headers.getlist("content-type")) != 1
                or "content-encoding" in req.headers
            ):
                await Response(status_code=400)(scope, receive, send)
                return
            body = bytearray()
            try:
                async with asyncio.timeout(QUEUE):
                    async for block in req.stream():
                        require(len(body) + len(block) <= MAX_BODY)
                        body.extend(block)
                validate_rpc(parse(body))
            except (Closed, TimeoutError):
                await Response(status_code=400)(scope, receive, send)
                return
            original = receive
            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await original()
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            receive = replay
        async with asyncio.timeout(INGRESS):
            await manager.handle_request(scope, receive, send)

    async with manager.run():
        cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            lifespan="off",
            ws="none",
            proxy_headers=False,
            access_log=False,
            log_level="warning",
        )
        await uvicorn.Server(cfg).serve()


async def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action",
        choices=["init", "inspect", "review", "serve", "verify", "answer", "reconcile"],
    )
    parser.add_argument("directory", type=Path)
    parser.add_argument("task")
    parser.add_argument("--accept")
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    base, task = args.directory.resolve(), args.task
    if not re.fullmatch("[a-zA-Z0-9-]{1,64}", task):
        raise Closed("task.invalid")
    if args.action == "answer":
        queue = base / "queue" / task
        for req in pending_requests(queue):
            if req.session_id != task or req.call_hash != req.recompute_hash():
                raise Closed("approval.invalid")
            print(json.dumps(req.to_document(), ensure_ascii=True, indent=2))
            choice = input("Type APPROVE to permit this exact request > ")
            if time.time() < req.expires_at:
                record_decision(
                    queue,
                    req,
                    APPROVE if choice == "APPROVE" else DENY,
                    secret("AEGIS_APPROVAL_KEY"),
                )
        return
    keys = [
        secret(k)
        for k in ("AEGIS_AUDIT_KEY", "AEGIS_HTTP_TOKEN", "AEGIS_APPROVAL_KEY")
        if k in os.environ
    ]
    require(len(set(keys)) == len(keys), "key.reused")
    if args.action == "serve":
        from gateway.authority.local import serve_edge

        require(args.port is None or 1024 <= args.port <= 65535, "port.invalid")
        require("AEGIS_AUDIT_KEY" not in os.environ, "ar.separate_task_identity")
        return await serve_edge(base, task, args.port)
    j = Journal(base, task, secret("AEGIS_AUDIT_KEY"))
    if args.action == "init":
        j.create()
        return
    with j.transaction():
        if args.action == "verify":
            print(
                json.dumps(dict(records=j.seq, head=j.head, task=task, state=j.state))
            )
            return
        if args.action == "reconcile":
            j.append("operator.reconciled", confirmed_head=args.accept)
            return
        # The local operator imports the independent inspection from the
        # gateway. The journal owner never starts an executable from servers.json.
        from gateway.core.activation import Node

        n = Node(base)
        require(n.name == n.trust["task"] and n.cfg["role"] == "journal")
        snap = read(base / ("inspection-" + task + ".json"))["snapshot"]
        fingerprint = digest(snap)
        project(snap, fingerprint)
        require(fingerprint == n.policy["review"])
        if args.action == "inspect":
            print(json.dumps(dict(snapshot=snap, fingerprint=fingerprint), indent=2))
            return
        require(
            args.action == "review" and args.accept == fingerprint,
            "review.digest_mismatch",
        )
        require(
            not j.state["pending"]
            and not j.state["activation"]
            and not j.state.get("closing"),
            "dispatch.unresolved",
        )
        require(j.state["generation"] + 1 == n.policy["generation"])
        if p := j.state["approval"]:
            j.append("abandoned", request_id=p["request_id"])
        atomic(base / ("approved-" + task + ".json"), canonical_json(snap))
        j.state.update(held=[], review=fingerprint)
        j.append("reviewed")


def entry():
    asyncio.run(main())


if __name__ == "__main__":
    entry()
