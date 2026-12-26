"""State coordinator and checkpoint witness. Run under different service identities."""

import asyncio
import hashlib
import hmac
import re
import sqlite3
import ssl
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout, TCPConnector, WSMsgType, web

from gateway.approval.gate import verify_proof
from gateway.core.canonical import canonical_json
from gateway.core.limits import (
    LEASE,
    MAX_SNAPSHOT,
    QUEUE,
    RPC,
    Clock,
    Closed,
    hex_id,
    integer,
    parse,
    require,
)
from gateway.core.state import derive, initial, project, tag, transition


def endpoint(url):
    require(
        isinstance(url, str)
        and url.isascii()
        and not re.search(r"[\x00-\x20\x7f\\]", url)
    )
    p = urlsplit(url)
    require(
        p.username is None
        and p.password is None
        and p.port != 0
        and "?" not in url
        and "#" not in url
    )
    require(
        p.scheme == "https"
        and p.hostname
        and not (p.username or p.password or p.query or p.fragment)
    )
    return url


def tls(server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations("ca.pem")
    ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def role(request, config):
    cert = request.transport.get_extra_info("ssl_object").getpeercert(binary_form=True)
    return config["peers"].get(hashlib.sha256(cert).hexdigest())


@asynccontextmanager
async def webclient():
    async with ClientSession(
        connector=TCPConnector(ssl=tls(), limit=256),
        timeout=ClientTimeout(total=RPC, connect=4),
        auto_decompress=False,
        trust_env=False,
        cookie_jar=__import__("aiohttp").DummyCookieJar(),
    ) as session:
        yield session


def database():
    db = sqlite3.connect("events.db", isolation_level=None)
    require(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",))
    db.execute("PRAGMA synchronous=FULL")
    require(db.execute("PRAGMA synchronous").fetchone() == (2,))
    db.execute("""CREATE TABLE IF NOT EXISTS events(
      task TEXT, seq INTEGER, head TEXT NOT NULL, doc TEXT NOT NULL,
      grant_id TEXT, PRIMARY KEY(task,seq), UNIQUE(task,grant_id))""")
    require(db.execute("PRAGMA integrity_check").fetchone() == ("ok",))
    return db


def newest(db, task):
    return db.execute(
        "SELECT seq,head,doc FROM events WHERE task=? ORDER BY seq DESC LIMIT 1",
        (task,),
    ).fetchone()


def put(db, task, seq, head, body, grant=None):
    db.execute(
        "INSERT INTO events VALUES(?,?,?,?,?)",
        (task, seq, head, canonical_json(body).decode(), grant),
    )


def task_id(s):
    require(isinstance(s, str) and re.fullmatch("[a-zA-Z0-9-]{1,64}", s))
    return s


class Writer:
    """A validated replay cache is safe only while this is the sole SQLite writer."""

    def __init__(self, db):
        self.db = db
        self.version = db.execute("PRAGMA data_version").fetchone()
        self.changes = db.total_changes

    def check(self):
        require(
            self.version == self.db.execute("PRAGMA data_version").fetchone()
            and self.changes == self.db.total_changes,
            "audit.external_write",
        )

    def append(self, *args):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.check()
            put(self.db, *args)
            self.db.execute("COMMIT")
            self.changes = self.db.total_changes
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise


@web.middleware
async def invalid(request, handler):
    try:
        if "Content-Encoding" in request.headers:
            raise web.HTTPBadRequest()
        return await handler(request)
    except (Closed, KeyError, ValueError, TypeError):
        raise web.HTTPConflict()
    except TimeoutError:
        raise web.HTTPServiceUnavailable()


def witness_app(cfg, db):
    writer, clock = Writer(db), Clock()
    heads = {}
    for t, n, head, raw, grant in db.execute("SELECT * FROM events ORDER BY task,seq"):
        prev, link, at = heads.get(task_id(t), (0, "", 0))
        receipt = parse(raw, 4096)
        require(
            set(receipt) == {"prev", "received_ns"}
            and canonical_json(receipt).decode() == raw
            and n == prev + 1
            and receipt["prev"] == link
            and hex_id(head)
            and grant is None
            and type(receipt["received_ns"]) is int
            and receipt["received_ns"] >= at
        )
        heads[t] = n, head, receipt["received_ns"]

    # No update, delete or reset endpoint. Only the coordinator can extend a head.
    async def checkpoint(req):
        if role(req, cfg) != "coordinator":
            raise web.HTTPForbidden()
        t = task_id(req.match_info["task"])
        msg = parse(await req.read(), 4096) if req.method == "POST" else None
        writer.check()
        n, head, at = heads.get(t, (0, "", 0))
        now = clock.now(at)
        if req.method == "POST":
            if (
                type(msg) is not dict
                or set(msg) != {"seq", "prev", "head"}
                or not integer(msg["seq"])
                or msg["seq"] != n + 1
                or msg["prev"] != head
                or not hex_id(msg["head"])
            ):
                raise web.HTTPConflict()
            writer.append(t, n + 1, msg["head"], {"prev": head, "received_ns": now})
            n, head = n + 1, msg["head"]
            heads[t] = n, head, now
        return web.json_response({"seq": n, "head": head})

    app = web.Application(client_max_size=4096, middlewares=[invalid])
    app.router.add_get("/head/{task}", checkpoint)
    app.router.add_post("/head/{task}", checkpoint)
    return app


class Ledger:
    def __init__(self, cfg, db, http):
        self.cfg, self.db, self.http = cfg, db, http
        self.locks = {}
        root = Path("ledger.key").read_bytes()
        self.key = derive(root, "ledger")
        path = Path("approval.pub")
        self.public = path.read_bytes() if path.exists() else None
        require(
            self.public is None or len(self.public) == 32 and self.public != root,
            "key.invalid",
        )
        self.url = endpoint(cfg["witness"])
        self.writer = Writer(db)
        self.clock = Clock()
        self.rules = {}
        self.reserved = {}
        self.tips = {}

    def mac(self, row):
        return tag(self.key, row)

    async def checkpoint(self, t, seq, head, prev=None):
        options = {} if prev is None else {"json": dict(seq=seq, head=head, prev=prev)}
        async with self.http.request(
            "GET" if prev is None else "POST",
            self.url + "/head/" + t,
            allow_redirects=False,
            **options,
        ) as r:
            require(
                r.status == 200
                and r.content_length is not None
                and r.content_length <= 4096
            )
            reply = parse(await r.read(), 4096)
            require(integer(reply["seq"]) and reply == dict(seq=seq, head=head))
            self.writer.check()

    async def load(self, t, full=False):
        self.writer.check()
        task_id(t)
        n, head, body = 0, "", {}
        if full or t not in self.tips:
            rules, seen, old, at = None, set(), initial(), 0
            for seq, mac, raw, grant in self.db.execute(
                "SELECT seq,head,doc,grant_id FROM events WHERE task=? ORDER BY seq",
                (t,),
            ):
                body = parse(raw, MAX_SNAPSHOT)
                require(
                    set(body)
                    == {"task", "seq", "prev", "event", "state", "at", "details"}
                    and canonical_json(body).decode() == raw
                    and body["task"] == t
                    and integer(body["seq"])
                    and seq == n + 1 == body["seq"]
                    and body["prev"] == head
                    and hex_id(mac)
                    and hmac.compare_digest(self.mac(body), mac)
                    and type(body["at"]) is int
                    and body["at"] >= at
                )
                d, event = body["details"], body["event"]
                require(d.get("grant") == grant)
                if event == "pending":
                    require(d["request_id"] not in seen)
                    seen.add(d["request_id"])
                if event == "operator.reconciled":
                    require(d["confirmed_head"] == head)
                if event == "reviewed":
                    require(d["rules"] is None)
                old, rules = transition(old, rules, event, d, body["at"])
                require(canonical_json(old) == canonical_json(body["state"]))
                n, head, at = seq, mac, body["at"]
            self.rules[t], self.reserved[t] = rules, seen
            self.tips[t] = (n, head)
        else:
            row = newest(self.db, t)
            if row:
                n, head, raw = row
                body = parse(raw, MAX_SNAPSHOT)
                require(
                    canonical_json(body).decode() == raw
                    and hmac.compare_digest(self.mac(body), head)
                )
            require(self.tips[t] == (n, head))
        self.clock.now(body.get("at", 0))
        await self.checkpoint(t, n, head)
        return n, head, body

    async def commit(self, t, last, event, details, proof=None):
        n, prev, old = last
        require(self.tips[t] == (n, prev))
        state = old.get("state", initial())
        at = self.clock.now(old.get("at", 0))
        if event == "dispatch":
            require(state["activation"] and "receipt_digest" in state["activation"])
        updated, rules = transition(state, self.rules[t], event, details, at)
        if event == "pending":
            require(details["request_id"] not in self.reserved[t], "approval.replayed")
            require(self.public is not None, "approval.channel_unavailable")
        if event == "dispatch":
            verify_proof(self.public, t, state, rules, details, proof)
        else:
            require(proof is None)
        if event == "operator.reconciled":
            require(details["confirmed_head"] == prev)
        row = dict(
            task=t,
            seq=n + 1,
            prev=prev,
            event=event,
            at=at,
            state=updated,
            details=details,
        )
        require(len(canonical_json(row)) <= MAX_SNAPSHOT)
        head = self.mac(row)
        self.writer.append(t, n + 1, head, row, details.get("grant"))
        await self.checkpoint(t, n + 1, head, prev)
        self.tips[t] = (n + 1, head)
        self.rules[t] = rules
        if event == "pending":
            self.reserved[t].add(details["request_id"])
        if event == "dispatch" and state["approval"]:
            require(
                self.clock.now(at) / 1e9 < state["approval"]["expires_at"],
                "approval.expired",
            )
        return n + 1, head, row

    @asynccontextmanager
    async def locked(self, t):
        lock = self.locks.setdefault(t, asyncio.Lock())
        async with asyncio.timeout(QUEUE):
            await lock.acquire()
        try:
            yield
        finally:
            lock.release()

    async def abandon(self, t, last):
        active = last[2].get("state", {}).get("activation")
        if active and not last[2]["state"]["pending"]:
            await self.online.cancel(active, t)
            return await self.commit(
                t, last, "ar.abandon", {"operation_id": active["operation_id"]}
            )
        p = last[2].get("state", {}).get("approval")
        if p:
            return await self.commit(
                t, last, "abandoned", dict(request_id=p["request_id"])
            )
        return last

    async def admin(self, req):
        if role(req, self.cfg) != "operator":
            raise web.HTTPForbidden()
        t = task_id(req.match_info["task"])
        msg = parse(await req.read(), 8192)
        require(
            type(msg) is dict and set(msg) <= {"action", "digest", "confirmed_head"}
        )
        async with self.locked(t):
            last = await self.load(t, full=True)
            if msg["action"] == "review":
                require(hex_id(msg["digest"]))
                last = await self.abandon(t, last)
                last = await self.commit(
                    t, last, "reviewed", dict(review=msg["digest"], rules=None)
                )
            elif msg["action"] == "reconcile":
                require(
                    not last[2]["state"]["activation"],
                    "ar.dual_reconciliation_required",
                )
                last = await self.commit(
                    t,
                    last,
                    "operator.reconciled",
                    dict(confirmed_head=msg["confirmed_head"]),
                )
            else:
                require(msg["action"] == "verify")
            return web.json_response(
                dict(seq=last[0], head=last[1], state=last[2].get("state", initial()))
            )

    async def stream(self, req):
        from gateway.authority.task import Operation
        from gateway.core.identity import caller

        if role(req, self.cfg) != "gateway":
            raise web.HTTPForbidden()
        t = task_id(req.match_info["task"])
        operation = Operation(self.node, self.online, self, caller(req, self.node), t)
        ws = web.WebSocketResponse(max_msg_size=MAX_SNAPSHOT + 1024, compress=False)
        await ws.prepare(req)
        try:
            async with asyncio.timeout(LEASE), self.locked(t):
                last = await self.abandon(t, await self.load(t))
                state = last[2]["state"]
                require(
                    not state["pending"]
                    and not state.get("closing")
                    and state["review"]
                )
                await ws.send_json(dict(seq=last[0], state=state))
                deadline = None
                async for frame in ws:
                    require(frame.type == WSMsgType.TEXT)
                    msg = parse(frame.data, MAX_SNAPSHOT + 1024)
                    if type(msg) is dict and set(msg) == {"end"} and msg["end"] is True:
                        break
                    extra = None
                    if not state["active"]:
                        require(set(msg) == {"snapshot"})
                        rules = project(msg["snapshot"], state["review"])
                        last = await self.commit(
                            t, last, "activated", dict(rules=rules)
                        )
                    else:
                        require(set(msg) == {"event", "details", "proof"})
                        event = msg["event"]
                        require(
                            event
                            in (
                                "listed",
                                "denied",
                                "catalog.drift",
                                "pending",
                                "ar.intent",
                                "ar.verified",
                                "dispatch",
                                "result",
                            )
                        )
                        d = msg["details"]
                        if event == "pending":
                            deadline = time.monotonic() + min(
                                d["expires_at"] - d["created_at"],
                                d["expires_at"] - self.clock.now() / 1e9,
                            )
                        gated = event == "dispatch" and state["approval"] is not None
                        if gated:
                            require(
                                deadline is not None and time.monotonic() < deadline,
                                "approval.expired",
                            )
                        last, extra = await operation.event(
                            last, event, d, msg["proof"]
                        )
                        if gated:
                            require(time.monotonic() < deadline, "approval.expired")
                    state = last[2]["state"]
                    await ws.send_json({"seq": last[0], "state": state, "extra": extra})
        except Exception as exc:
            from journal import AuditFault

            reason = (
                "audit.unwritable"
                if isinstance(exc, AuditFault)
                else str(exc)
                if isinstance(exc, Closed)
                else ""
            )
            if reason in {"audit.integrity", "audit.checkpoint", "audit.unwritable"}:
                await ws.send_json({"abort": reason})
            await ws.close(code=1011)
            # Logging can fail for the same reason as journal append (EFBIG,
            # ENOSPC). Never let a diagnostic preempt the authenticated abort.
            try:
                print("state closed", type(exc).__name__, flush=True)
            except OSError:
                pass
        return ws


async def run_web(app, cfg):
    runner = web.AppRunner(
        app, access_log=None, shutdown_timeout=3, auto_decompress=False
    )
    await runner.setup()
    await web.TCPSite(runner, cfg["host"], cfg["port"], ssl_context=tls(True)).start()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


async def serve(cfg):
    db = database()
    if cfg["role"] == "witness":
        return await run_web(witness_app(cfg, db), cfg)
    from gateway.core.activation import Node
    from gateway.core.identity import Online, session

    node = Node()
    require(node.trust["task"] == node.name)
    async with session(node, node.trust["task_witness"]) as http:
        async with session(node, node.trust["authority"]) as authority_http:
            ledger = Ledger(cfg, db, http)
            ledger.node = node
            ledger.online = Online(node, authority_http)
            await serve_ledger(ledger, db, cfg)


async def serve_ledger(ledger, db, cfg):
    for (t,) in db.execute("SELECT DISTINCT task FROM events").fetchall():
        await ledger.load(t, full=True)
    app = web.Application(client_max_size=8192, middlewares=[invalid])
    app.router.add_post("/admin/{task}", ledger.admin)
    app.router.add_get("/tx/{task}", ledger.stream)
    await run_web(app, cfg)
