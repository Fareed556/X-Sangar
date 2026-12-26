"""X-Sangar HTTP MCP server."""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from aiohttp import web


PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "X-Sangar"
SERVER_VERSION = "1.0.0"


def tools() -> list[dict[str, Any]]:
    return [
        {
            "name": "health",
            "description": "Check whether the X-Sangar server is running.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "echo",
            "description": "Return text exactly as supplied.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "sha256",
            "description": "Create a SHA-256 hash of UTF-8 text.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "utc_time",
            "description": "Return the current UTC timestamp.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "server_info",
            "description": "Return X-Sangar server metadata.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
    ]


def text_result(text: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": False,
    }


def tool_result(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "health":
        return text_result("ok")
    if name in ("echo", "sha256"):
        text = arguments.get("text")
        if not isinstance(text, str):
            return text_result(f"Invalid arguments: text must be a string")
        if name == "echo":
            return text_result(text)
        return text_result(hashlib.sha256(text.encode("utf-8")).hexdigest())
    if name == "utc_time":
        return text_result(datetime.now(timezone.utc).isoformat())
    if name == "server_info":
        return text_result(json.dumps({
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "protocolVersion": PROTOCOL_VERSION,
        }, ensure_ascii=False, sort_keys=True))
    return {
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
        "isError": True,
    }


async def handle_message(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

    method = message.get("method")
    request_id = message.get("id")
    params = message.get("params") or {}

    if not isinstance(method, str):
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32600, "message": "Invalid Request"}}
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": tools()}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid params"}}
        return {"jsonrpc": "2.0", "id": request_id, "result": tool_result(name, arguments)}
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}}


def create_app() -> web.Application:
    token = os.environ.get("X_SANGAR_TOKEN", "").strip()
    cors_origin = os.environ.get("X_SANGAR_CORS_ORIGIN", "").strip()

    @web.middleware
    async def authentication(request: web.Request, handler):
        if token and request.path != "/health":
            authorization = request.headers.get("Authorization", "")
            if authorization != f"Bearer {token}":
                raise web.HTTPUnauthorized(text="Bearer authentication required")
        response = await handler(request)
        if cors_origin:
            response.headers["Access-Control-Allow-Origin"] = cors_origin
            response.headers["Vary"] = "Origin"
        return response

    app = web.Application(middlewares=[authentication])

    async def options(request: web.Request) -> web.Response:
        return web.Response(headers={
            "Access-Control-Allow-Origin": cors_origin or "*",
            "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Max-Age": "3600",
        })

    async def health(request: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "server": SERVER_NAME})

    async def mcp(request: web.Request) -> web.Response:
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        try:
            message = await request.json()
        except json.JSONDecodeError:
            raise web.HTTPBadRequest(text="Invalid JSON")

        if isinstance(message, list):
            responses = []
            for item in message:
                response = await handle_message(item)
                if response is not None:
                    responses.append(response)
            return web.json_response(responses)

        response = await handle_message(message)
        if response is None:
            return web.Response(status=202)
        return web.json_response(response)

    app.router.add_get("/health", health)
    app.router.add_post("/mcp", mcp)
    app.router.add_options("/mcp", options)
    app.router.add_get("/", health)
    return app


def entry() -> None:
    host = os.environ.get("X_SANGAR_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("X_SANGAR_PORT", os.environ.get("PORT", "8000")))
    token = os.environ.get("X_SANGAR_TOKEN", "").strip()
    if host not in ("127.0.0.1", "localhost", "::1") and not token:
        raise SystemExit("X_SANGAR_TOKEN is required when X_SANGAR_HOST is not localhost")
    web.run_app(create_app(), host=host, port=port)


if __name__ == "__main__":
    entry()
