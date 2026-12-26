"""The MCP server the agent connects to."""

from __future__ import annotations

import os
from typing import Any

import anyio
import mcp_types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from gateway import __version__
from gateway.core.limits import MAX_BODY, parse, require, validate_rpc
from gateway.proxy.router import Router

SERVER_NAME = "X-Aegis"


def build_server(router: Router) -> Server[Any]:
    """Expose ``router`` as an MCP server. Only tools are served (decision D10)."""

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=await router.list_tools())

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        from gateway.core.activation import ORIGIN, ESC, equals

        meta = dict(params.meta) if params.meta else {}
        require(params.model_fields_set <= {"name", "arguments", "meta"})
        require(ORIGIN in meta and ESC not in meta)
        origin = meta[ORIGIN]
        equals(origin["identity"]["payload"], principal_id=router.supervisor)
        return await router.call_tool(params.name, dict(params.arguments or {}), origin)

    return Server(
        SERVER_NAME,
        version=__version__,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )


async def _frames(stream):
    while True:
        line = await anyio.to_thread.run_sync(stream.readline, MAX_BODY + 1)
        if not line:
            return
        require(line.endswith(b"\n"), "input.frame")
        validate_rpc(parse(line))
        yield line.decode("utf8")


async def serve_stdio(server: Server[Any]) -> None:
    # Bound and validate frames before SDK model conversion can discard duplicate keys.
    # Divert stdin while the private reader owns the wire, as in the SDK transport.
    with os.fdopen(os.dup(0), "rb") as stream, open(os.devnull, "rb") as empty:
        os.dup2(empty.fileno(), 0)
        try:
            async with stdio_server(stdin=_frames(stream)) as (
                read_stream,
                write_stream,
            ):
                await server.run(
                    read_stream, write_stream, server.create_initialization_options()
                )
        finally:
            os.dup2(stream.fileno(), 0)
