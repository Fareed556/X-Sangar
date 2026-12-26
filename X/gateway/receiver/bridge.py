"""One unprivileged MCP connection to the reviewed receiver, including TLS over AF_UNIX."""

from contextlib import asynccontextmanager
from urllib.parse import urlsplit
import aiohttp
from gateway.core.identity import session, tls, post
from gateway.core.limits import require
from gateway.core.activation import ESC


class SecureUnix(aiohttp.UnixConnector):
    # aiohttp's standard UnixConnector does not negotiate TLS.
    async def _create_connection(self, req, traces, timeout):
        require(
            req.is_ssl()
            and hasattr(req.ssl, "check_hostname")
            and req.ssl.check_hostname
        )
        _, proto = await self._loop.create_unix_connection(
            self._factory, self.path, ssl=req.ssl, server_hostname=req.url.host
        )
        return proto


@asynccontextmanager
async def link(node, spec):
    from mesh import RemoteTools

    name = spec["peer"]
    url = spec["url"]
    require(urlsplit(url).path == "/mcp" and url == node.trust["urls"][name] + "/mcp")
    if "socket" in spec:
        connector = SecureUnix(path=spec["socket"])
        async with aiohttp.ClientSession(
            connector=connector,
            cookie_jar=aiohttp.DummyCookieJar(),
            auto_decompress=False,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as http:
            yield ProtectedTools(
                RemoteTools(
                    http, dict(url=url, version=spec["version"]), tls(node, name)
                )
            )
    else:
        async with session(node, name) as http:
            yield ProtectedTools(
                RemoteTools(http, dict(url=url, version=spec["version"]))
            )


class ProtectedTools:
    def __init__(self, remote):
        self.remote = remote

    async def list_tools(self):
        return await self.remote.list_tools()

    async def issue(self, doc):
        return await post(
            self.remote.http,
            self.remote.url[:-4] + "/v2/activations",
            doc,
            ssl=self.remote.ssl,
        )

    async def dispatch(self, name, args, meta):
        import mcp_types as types

        data = await self.remote.rpc(
            "tools/call", dict(name=name, arguments=args), {ESC: meta}
        )
        return types.CallToolResult.model_validate(data)
