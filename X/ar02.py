"""Start one AR-02 role from a private configuration directory."""

import asyncio, os
from aiohttp import web
from gateway.core.activation import Node, wire
from gateway.core.canonical import canonical_json
from gateway.core.identity import broker, caller, tls, session, Online
from gateway.core.limits import require
from gateway.receiver.activation import Receiver
from gateway.receiver.executor import executor
from gateway.receiver.http import app_for
from gateway.authority.store import Store
from gateway.authority.service import Authority


async def serve(app, n):
    runner = web.AppRunner(
        app, access_log=None, shutdown_timeout=3, auto_decompress=False
    )
    await runner.setup()
    cfg = n.cfg
    if "socket" in cfg:
        site = web.UnixSite(runner, cfg["socket"], ssl_context=tls(n))
    else:
        site = web.TCPSite(runner, cfg["host"], cfg["port"], ssl_context=tls(n))
    await site.start()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


async def main():
    os.umask(0o077)
    n = Node()
    if n.name == n.trust["authority"]:
        async with session(n, n.trust["witness"]) as http:
            s = Store(n, http)
            await s.start()
            await serve(Authority(s).app(), n)
        return
    async with session(n, n.trust["authority"]) as http:
        online = Online(n, http)
        if n.cfg["role"] == "broker":

            async def register(req):
                try:
                    client = caller(req, n)
                    require(
                        req.content_type == "application/json"
                        and "Content-Encoding" not in req.headers
                        and "Origin" not in req.headers
                    )
                    doc = await broker(n, online, client, wire(await req.read(), 2**20))
                    return web.Response(
                        body=canonical_json(doc), content_type="application/json"
                    )
                except Exception:
                    raise web.HTTPForbidden()

            app = web.Application(client_max_size=2**20)
            app.router.add_post("/v2/identity", register)
            await serve(app, n)
        elif n.cfg["role"] == "journal":
            from gateway.authority.local import Local

            await serve(Local(n, online).app(), n)
        else:
            require(n.cfg["role"] == "receiver")
            async with executor(n) as backend:
                await serve(app_for(Receiver(n, online, backend)), n)


def entry():
    import argparse
    argparse.ArgumentParser(description=__doc__).parse_args()
    asyncio.run(main())


if __name__ == "__main__":
    entry()
