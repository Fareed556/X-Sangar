"""Security regressions against disposable task state. No live services required."""

import asyncio
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_types as types

from aegis import validate_arguments
from gateway.approval.channel import (
    CallbackChannel,
    FileChannel,
    pending_requests,
    record_decision,
)
from gateway.approval.gate import (
    APPROVE,
    ApprovalGate,
    ApprovalRequest,
    commitment,
    sign_decision,
    verification_key,
    verify_proof,
)
from gateway.core import limits as bounds
from gateway.core.canonical import call_hash, canonical_json, digest
from gateway.core.limits import Catalog, Clock, Closed, parse, validate_rpc
from gateway.core.state import compile_rules, derive, session, tag
from journal import Journal, atomic
from services import endpoint


class JournalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = secrets.token_bytes(32)
        self.sign = secrets.token_hex(32)
        env = patch.dict(os.environ, AEGIS_APPROVAL_KEY=self.sign)
        env.start()
        self.addCleanup(env.stop)
        self.snap = dict(
            config={"svc": ["/bin/false"]},
            catalogs={
                "svc": {
                    n: dict(name=n, inputSchema={"type": "object"})
                    for n in ("read", "send", "get", "safe")
                }
            },
            policy={
                "$session": {"max_calls": 4, "max_approval_requests": 1},
                "svc": {
                    "read": {"label": "sensitive_source"},
                    "send": {"label": "sink"},
                    "get": {"label": "untrusted_source"},
                    "safe": {"label": "public", "max_calls": 1},
                },
            },
        )
        atomic(self.root / "approved-task.json", canonical_json(self.snap))
        self.j = self.open()
        self.j.create()
        with self.j.transaction():
            self.review(self.j)

    def open(self):
        return Journal(self.root, "task", self.key)

    def review(self, j):
        j.state["review"] = digest(self.snap)
        j.append("reviewed")

    def dispatch(self, j, tool):
        j.append("dispatch", tool="svc__" + tool, binding=digest(tool), grant=None)

    def result(self, j, tool):
        j.append("result", tool="svc__" + tool, binding=digest(tool), failed=False)

    def test_crash_fences_and_operator_head(self):
        # Hard exit from a different interpreter directly after durable dispatch.
        script = """from journal import Journal
from pathlib import Path
import os,sys
j=Journal(Path(sys.argv[1]),'task',bytes.fromhex(os.environ['LAB_KEY']))
with j.transaction():
    j.append('dispatch',tool='svc__safe',binding='0'*64,grant=None)
    os._exit(71)
"""
        proc = subprocess.run(
            [sys.executable, "-c", script, str(self.root)],
            env=dict(os.environ, LAB_KEY=self.key.hex()),
            cwd=Path(__file__).resolve().parents[1],
        )
        self.assertEqual(proc.returncode, 71)
        with self.open().transaction() as j:
            self.assertTrue(j.state["pending"])
            self.assertEqual(j.state["total_calls"], 1)
            for attempt in (
                lambda: self.dispatch(j, "safe"),
                lambda: self.review(j),
                lambda: self.result(j, "read"),
                lambda: j.append("operator.reconciled", confirmed_head="0" * 64),
            ):
                with self.assertRaises(Closed):
                    attempt()
            j.append("operator.reconciled", confirmed_head=j.head)
        with self.open().transaction() as j:
            self.assertTrue(j.state["sensitive"])
            with self.assertRaises(Closed):
                self.dispatch(j, "send")

    def test_concurrent_authority_and_quota(self):
        with self.j.transaction() as j:
            with self.assertRaisesRegex(Closed, "busy"):
                with self.open().transaction():
                    self.fail()
            self.dispatch(j, "safe")
            with self.assertRaises(Closed):
                self.result(j, "get")
            self.result(j, "safe")
            self.review(j)
        with self.open().transaction() as j:
            self.assertEqual(session(j.state).calls_by_tool, {("svc", "safe"): 1})
            with self.assertRaisesRegex(Closed, "limit.tool"):
                self.dispatch(j, "safe")
            for _ in range(3):
                self.dispatch(j, "read")
                self.result(j, "read")
            j.state.update(total_calls=0, sensitive=False)
            with self.assertRaisesRegex(Closed, "limit.session"):
                self.dispatch(j, "read")
            with self.assertRaisesRegex(Closed, "sensitive"):
                self.dispatch(j, "send")

    def test_no_reset_of_taint_or_budget(self):
        with self.j.transaction() as j:
            self.dispatch(j, "get")
            self.result(j, "get")
            with self.assertRaises(Closed):
                self.dispatch(j, "send")
            now = time.time()
            req = dict(
                tool="svc__send",
                binding=digest(1),
                request_id=secrets.token_hex(16),
                commitment=digest(2),
                created_at=now,
                expires_at=now + 30,
            )
            j.append("pending", **req)
            j.append("abandoned", request_id=req["request_id"])
            self.review(j)
        with self.open().transaction() as j:
            self.assertTrue(j.state["tainted"])
            with self.assertRaisesRegex(Closed, "replayed"):
                j.append("pending", **req)
            with self.assertRaisesRegex(Closed, "budget"):
                j.append("pending", **dict(req, request_id=secrets.token_hex(16)))
            self.assertEqual(j.state["approval_requests"], 1)

    def test_authenticated_but_illegal_transition(self):
        lines = self.j.log.read_bytes().splitlines()
        row = json.loads(lines[-1])
        row.pop("mac")
        row["state"]["sensitive"] = 0
        sig = tag(derive(self.key, "journal"), row)
        self.j.log.write_bytes(
            lines[0] + b"\n" + canonical_json(dict(row, mac=sig)) + b"\n"
        )
        atomic(self.j.anchor, sig.encode())
        with self.assertRaisesRegex(Closed, "integrity"):
            self.open().read()

    def test_duplicate_key_and_partial_record(self):
        original = self.j.log.read_bytes()
        for data in [
            original.replace(b'{"at":', b'{"at":0,"at":', 1),
            original + b'{"seq":',
        ]:
            self.j.log.write_bytes(data)
            with self.assertRaisesRegex(Closed, "integrity"):
                self.open().read()

    def test_split_commit_closed(self):
        from journal import AuditFault

        with self.j.transaction() as j:
            with patch("journal.atomic", side_effect=OSError("disk full")):
                with self.assertRaises(AuditFault):
                    self.dispatch(j, "safe")
        with self.assertRaisesRegex(Closed, "checkpoint"):
            self.open().read()

    def test_clock_rollback_restart(self):
        with patch("time.time_ns", return_value=1):
            with self.assertRaisesRegex(Closed, "clock"):
                self.open().read()

    def test_anchor_replaced_during_open_transaction(self):
        with self.j.transaction() as j:
            atomic(j.anchor, b"0" * 64)
            original = j.log.read_bytes()
            with self.assertRaisesRegex(Closed, "checkpoint"):
                self.dispatch(j, "safe")
            self.assertEqual(original, j.log.read_bytes())

    def test_monotonic_expiry_at_authority(self):
        with self.j.transaction() as j:
            self.dispatch(j, "get")
            self.result(j, "get")
            now = time.time()
            req = dict(
                tool="svc__send",
                binding=digest(1),
                request_id=secrets.token_hex(16),
                commitment=digest(2),
                created_at=now,
                expires_at=now + 30,
            )
            j.append("pending", **req)
            with patch("journal.time.monotonic", return_value=j.deadline):
                with self.assertRaisesRegex(Closed, "expired"):
                    j.append(
                        "dispatch",
                        tool=req["tool"],
                        binding=req["binding"],
                        grant=req["request_id"],
                    )
            self.assertFalse(j.state["pending"])

    def test_key_domains(self):
        self.assertEqual(
            len(
                {
                    derive(self.key, p)
                    for p in (
                        "ledger",
                        "journal",
                        "local-binding",
                        "edge-binding",
                        "approval-binding",
                        "approval-signature",
                        "approval-attestation",
                    )
                }
            ),
            7,
        )
        with self.assertRaises(Closed):
            Journal(self.root, "task", self.sign.encode())
        with self.assertRaises(Closed):
            Journal(self.root, "task", b"short")
        with self.assertRaises(Closed):
            Journal(self.root, "../task", self.key)
        self.assertNotEqual(self.j.mac("x"), tag(self.j.key, "x"))


class InputTests(unittest.TestCase):
    def test_malformed(self):
        for data in (
            b'{"x":{"a":1,"a":2}}',
            b"NaN",
            b"1e400",
            b"-Infinity",
            b"\xff",
            rb'"\ud800"',
            b"[" * 10000 + b"]" * 10000,
            b" " * bounds.MAX_BODY + b"1",
        ):
            with self.assertRaises(Closed):
                parse(data)
        q = dict(jsonrpc="2.0", method="tools/call", params=dict(name="a__b"), id=2)
        for bad in (
            dict(id=True),
            dict(params=[]),
            dict(params={"name": False}),
            dict(params={"name": "x", "arguments": []}),
            dict(id=2**60),
        ):
            with self.assertRaises(Closed):
                validate_rpc(dict(q, **bad))

    def test_policy_schema_endpoint(self):
        for data in (
            {"s": {"t": {"label": "pubilc"}}},
            {"s": {"t": {"label": "public", "approval": 1}}},
            {"s": {"t": {"label": "public", "max_calls": False}}},
            {"$session": {"max_calls": -1}},
            {"$session": {"max_approval_requests": False}},
            {"other": {}},
        ):
            with self.assertRaises(Closed):
                compile_rules(data, ["s"])
        for url in (
            "http://example.invalid",
            "https://@host",
            "https://x:0",
            "https://x/\ry",
            "https://x/#",
        ):
            with self.assertRaises((Closed, ValueError)):
                endpoint(url)
        for schema in (
            {"required": ["target"]},
            {"$ref": "https://example.invalid/schema"},
        ):
            with self.assertRaisesRegex(Closed, "input.schema"):
                validate_arguments(schema, {})

    def test_catalog_limits(self):
        cat = Catalog()
        for i in range(bounds.MAX_TOOLS):
            cat.add(
                types.Tool.model_validate(
                    dict(name=str(i), inputSchema={"type": "object"})
                )
            )
        for name in ("0", "overflow"):
            with self.assertRaises(Closed):
                cat.add(
                    types.Tool.model_validate(
                        dict(name=name, inputSchema={"type": "object"})
                    )
                )
        with self.assertRaisesRegex(Closed, "limit"):
            Catalog().add(
                types.Tool.model_validate(
                    dict(
                        name="big",
                        description="a" * bounds.MAX_RESPONSE,
                        inputSchema={"type": "object"},
                    )
                )
            )
        cat.advance("again")
        for cursor in ("again", "", True, "x" * 1025):
            with self.assertRaises(Closed):
                cat.advance(cursor)

    def test_timeout_and_clock(self):
        self.assertLess(bounds.BACKEND, bounds.RPC)
        self.assertLess(
            bounds.MAX_TTL + 2 * bounds.CATALOG + bounds.BACKEND + 4 * bounds.RPC,
            bounds.TRANSACTION,
        )
        self.assertLess(bounds.TRANSACTION, bounds.LEASE)
        self.assertLess(bounds.QUEUE + bounds.LEASE, bounds.INGRESS)
        for ttl in (0, -1, 301, True, float("nan")):
            with self.assertRaises(Closed):
                ApprovalGate(None, None, ttl_seconds=ttl)
        clock = Clock()
        with patch("time.time_ns", return_value=clock.wall + 4_000_000_000):
            with self.assertRaises(Closed):
                clock.now()


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_cumulative_sse_limit(self):
        from aiohttp import web, ClientSession
        from mesh import decode

        async def frames(req):
            # Every frame is small and carries no response ID.
            return web.Response(
                body=(b'data: {"hint":"' + b"x" * 300 + b'"}\n\n') * 7000,
                content_type="text/event-stream",
            )

        app = web.Application()
        app.router.add_get("/", frames)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        async with ClientSession() as client:
            async with client.get(
                "http://127.0.0.1:" + str(runner.addresses[0][1])
            ) as r:
                with self.assertRaises(Closed):
                    await decode(r)

    async def test_multi_page_limits_both_clients(self):
        from gateway.proxy.upstream import ClientUpstream
        from mesh import RemoteTools, MODERN
        from aiohttp import web, ClientSession
        from types import SimpleNamespace

        class Pages:
            async def list_tools(self, cursor):
                return SimpleNamespace(tools=[], next_cursor="repeat")

        with self.assertRaisesRegex(Closed, "cursor"):
            await ClientUpstream(Pages()).list_tools()
        calls = []

        async def pages(req):
            q = await req.json()
            calls.append(q["method"])
            result = (
                {"supportedVersions": [MODERN]}
                if q["method"] == "server/discover"
                else {"tools": [], "nextCursor": str(len(calls))}
            )
            return web.json_response(dict(jsonrpc="2.0", id=q["id"], result=result))

        # Use the real local TLS fixture for the remote path.
        import ssl
        import subprocess
        from aiohttp import TCPConnector

        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "server.pem"
            key = Path(tmp) / "key.pem"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            client_context = ssl.create_default_context(cafile=cert)
            app = web.Application()
            app.router.add_post("/", pages)
            runner = web.AppRunner(app)
            await runner.setup()
            self.addAsyncCleanup(runner.cleanup)
            await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
            async with ClientSession(
                connector=TCPConnector(ssl=client_context)
            ) as client:
                remote = RemoteTools(
                    client,
                    dict(
                        url="https://127.0.0.1:" + str(runner.addresses[0][1]),
                        version=MODERN,
                    ),
                )
                with self.assertRaisesRegex(Closed, "too_many_pages"):
                    await remote.list_tools()
                self.assertEqual(calls.count("tools/list"), bounds.MAX_PAGES)


class ApprovalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.call = call_hash("t", "s", "tool", {}, digest(1))
        now = time.time()
        self.req = ApprovalRequest(
            secrets.token_hex(16),
            "t",
            "s",
            "tool",
            {},
            digest(1),
            self.call,
            (),
            now,
            now + 10,
        )

    async def test_concurrent_review_cancel_and_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            future = asyncio.create_task(FileChannel(d).submit(self.req))
            await asyncio.sleep(0.01)
            self.assertEqual(pending_requests(d), [self.req])
            record_decision(d, self.req, APPROVE, self.key)
            with self.assertRaises(FileExistsError):
                record_decision(d, self.req, APPROVE, self.key)
            future.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await future
            self.assertFalse(list(d.rglob("*.json")))
            with self.assertRaises(FileNotFoundError):
                record_decision(d, self.req, APPROVE, self.key)

    async def test_bad_grant_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            future = asyncio.create_task(FileChannel(d).submit(self.req))
            await asyncio.sleep(0.01)
            atomic(
                d / "decisions" / (self.req.request_id + ".json"), b'{"mac":1,"mac":2}'
            )
            with self.assertRaises(Closed):
                await future
            self.assertFalse(list(d.rglob("*.json")))

    async def test_signed_context(self):
        grant = sign_decision(self.key, self.req, APPROVE)
        state = dict(
            approval=dict(
                tool="s__tool",
                request_id=grant.request_id,
                commitment=commitment(self.key, self.call),
                expires_at=grant.expires_at,
            )
        )
        rules = dict(tools={"s__tool": dict(definition=digest(1))})

        def verify(task, signature):
            verify_proof(
                verification_key(self.key),
                task,
                state,
                rules,
                dict(grant=grant.request_id),
                signature,
            )

        verify("t", grant.signature)
        with self.assertRaises(Closed):
            verify("u", grant.signature)
        with self.assertRaises(Closed):
            verify("t", "0" * 128)
        state["approval"]["expires_at"] += 1
        with self.assertRaises(Closed):
            verify("t", grant.signature)

    async def test_at_expiry_and_backwards(self):
        for end in (99, 105):
            times = iter([100, end])
            gate = ApprovalGate(
                CallbackChannel(lambda _: True, self.key),
                self.key,
                ttl_seconds=5,
                clock=lambda: next(times),
            )
            result = await gate.authorise(
                session_id="t",
                server="s",
                tool="tool",
                arguments={},
                definition_hash=digest(1),
                reasons=(),
                execution_hash=lambda: self.call,
            )
            self.assertFalse(result.granted)
            self.assertEqual(result.reason, "approval.expired")


if __name__ == "__main__":
    unittest.main(verbosity=2)
