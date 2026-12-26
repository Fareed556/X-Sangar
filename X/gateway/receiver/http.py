"""The only public receiver routes. The control document never reaches the backend."""

import socket, struct
from aiohttp import web
from gateway.core.identity import caller
from gateway.core.activation import wire
from gateway.core.canonical import canonical_json
from gateway.core.limits import require


def app_for(receiver):
    from mesh import rpc_request

    n = receiver.node

    def peer(req):
        who = caller(req, n)
        if "socket" in n.cfg:
            sock = req.transport.get_extra_info("socket")
            _, uid, _ = struct.unpack(
                "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            require(uid == n.cfg["uids"][who])
        return who

    async def issue(req):
        try:
            require(
                req.content_type == "application/json"
                and "Origin" not in req.headers
                and "Content-Encoding" not in req.headers
            )
            require(
                len(req.headers.getall("Content-Type", [])) == 1
                and req.content_length is not None
                and not req.query_string
                and "Mcp-Session-Id" not in req.headers
            )
            doc = await receiver.issue(peer(req), wire(await req.read()))
            return web.Response(
                body=canonical_json(doc), content_type="application/json"
            )
        except Exception:
            raise web.HTTPForbidden()

    async def mcp(req):
        try:
            return await rpc_request(req, receiver, receiver_peer=peer(req))
        except Exception:
            raise web.HTTPForbidden()

    app = web.Application(client_max_size=2**20)
    app.router.add_post("/v2/activations", issue)
    app.router.add_post("/mcp", mcp)
    return app
