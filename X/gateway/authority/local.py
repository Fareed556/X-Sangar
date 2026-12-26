"""Journal service owns the audit credential and locked journal, never the bridge."""

import os
from contextlib import asynccontextmanager, AsyncExitStack
from pathlib import Path
from aiohttp import web
from services import Ledger
from journal import Journal
from gateway.core.limits import require, read, Clock
from gateway.core.activation import Node
from gateway.core.identity import session


class Local(Ledger):
    def __init__(self, node, online):
        self.node, self.online, self.clock = node, online, Clock()
        self.cfg = read(Path("service.json"))
        self.public = Path("approval.pub").read_bytes()
        self.key = Path("journal.key").read_bytes()
        require(
            len(self.public) == 32 and self.public != self.key and len(self.key) >= 32
        )
        self.current, self.locks, self.rules = {}, {}, {}
        require(node.name == node.trust["task"] and not os.getenv("AEGIS_APPROVAL_KEY"))

    @asynccontextmanager
    async def locked(self, t):
        async with super().locked(t):
            j = Journal(Path("."), t, self.key)
            j.public = self.public
            with j.transaction():
                self.current[t] = j
                try:
                    yield
                finally:
                    self.current.pop(t)

    async def load(self, t, full=False):
        j = self.current[t]
        self.rules[t] = j.rules
        return j.seq, j.head, dict(state=j.state)

    async def commit(self, t, last, event, details, proof=None):
        j = self.current[t]
        require(last[:2] == (j.seq, j.head))
        if event == "dispatch":
            require(j.state["activation"] and "receipt_digest" in j.state["activation"])
        j.append(event, proof=proof, **details)
        return await self.load(t)

    def app(self):
        app = web.Application()
        app.router.add_get("/tx/{task}", self.stream)
        return app


async def serve_edge(base, task, port):
    from mesh import router, serve_stdio, build_server
    from aegis import http

    os.chdir(base)
    n = Node()
    cfg = read(Path("service.json"))
    require(cfg["role"] == "gateway" and cfg["supervisors"][task] in cfg["tasks"][task])
    async with AsyncExitStack() as stack, session(n, n.trust["task"]) as conn:
        obj = await router(cfg, conn, task, stack)
        obj.supervisor = cfg["supervisors"][task]
        server = build_server(obj)
        if port is None:
            await serve_stdio(server)
        else:
            await http(server, port)
