"""Standalone X-Sangar utilities. No gateway tools, credentials or upstream dispatch."""

import argparse
import hashlib
import hmac
import re
import json
import os
from datetime import datetime, timezone
from typing import Any

from aiohttp import web
from jsonschema import Draft202012Validator

from gateway.core.limits import Closed, MAX_BODY, parse


PROTOCOL_VERSION = "2025-11-25"
SUPPORTED = (PROTOCOL_VERSION, "2025-06-18")
SERVER_NAME = "X-Sangar"
SERVER_VERSION = "1.1.0"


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


_VALIDATORS = {t["name"]: Draft202012Validator(t["inputSchema"]) for t in tools()}


def text_result(text: str, *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": error}


def tool_result(name: str, arguments: dict[str, Any], version=PROTOCOL_VERSION):
    validator = _VALIDATORS.get(name)
    if validator is None:
        return text_result("Unknown tool", error=True)
    if not validator.is_valid(arguments):
        return text_result("Invalid tool arguments", error=True)
    if name == "health":
        return text_result("ok")
    if name == "echo":
        return text_result(arguments["text"])
    if name == "sha256":
        return text_result(hashlib.sha256(arguments["text"].encode("utf-8")).hexdigest())
    if name == "utc_time":
        return text_result(datetime.now(timezone.utc).isoformat())
    if name == "server_info":
        return text_result(json.dumps({
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
            "protocolVersion": version,
            "supportedProtocolVersions": SUPPORTED,
        }, sort_keys=True))
    raise RuntimeError("Unimplemented utility")


def rpc_error(code, message, request_id=None):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


async def handle_message(message: Any, version=PROTOCOL_VERSION) -> dict | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return rpc_error(-32600, "Invalid Request")
    method = message.get("method")
    if not isinstance(method, str) or not method or "error" in message or "result" in message:
        return rpc_error(-32600, "Invalid Request")
    # Never dispatch a call or send an RPC response for an id-less notification.
    if "id" not in message:
        return None
    rid = message["id"]
    if type(rid) not in (str, int):
        return rpc_error(-32600, "Invalid Request")
    params = message.get("params", {})
    invalid = rpc_error(-32602, "Invalid params", rid)
    if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
        return invalid
    if method == "initialize":
        requested = params.get("protocolVersion")
        info = params.get("clientInfo")
        if (not isinstance(requested, str) or not requested
                or not isinstance(params.get("capabilities"), dict)
                or not isinstance(info, dict)
                or not all(isinstance(info.get(k), str) for k in ("name", "version"))):
            return invalid
        result = {
            "protocolVersion": requested if requested in SUPPORTED else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": tools()}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            return invalid
        if name not in _VALIDATORS:
            return rpc_error(-32602, "Unknown tool", rid)
        result = tool_result(name, args, version)
        if result["isError"]:
            return invalid
    else:
        return rpc_error(-32601, "Method not found", rid)
    return {"jsonrpc": "2.0", "id": rid, "result": result}


_ALLOWED_HEADERS = ("Authorization", "Content-Type", "Accept", "MCP-Protocol-Version")
_ALLOWED_NAMES = {key.lower() for key in _ALLOWED_HEADERS}


def create_app() -> web.Application:
    token = os.environ.get("X_SANGAR_TOKEN", "").strip()
    origin = os.environ.get("X_SANGAR_CORS_ORIGIN", "").strip()
    if origin and not re.fullmatch(
        r"(?:https?|chrome-extension|moz-extension)://(?:[A-Za-z0-9.-]+|\[[\da-fA-F:]+\])(?::\d{1,5})?",
        origin,
    ):
        raise ValueError("Configure one exact browser origin without a path or wildcard")

    @web.middleware
    async def authentication(request, handler):
        origins = request.headers.getall("Origin", [])
        if origins and (not origin or origins != [origin]):
            raise web.HTTPForbidden()
        if request.method == "OPTIONS":
            if (not origins or request.path != "/mcp"
                    or request.headers.getall("Access-Control-Request-Method", []) != ["POST"]):
                raise web.HTTPForbidden()
            requested = {
                name.strip().lower()
                for value in request.headers.getall("Access-Control-Request-Headers", [])
                for name in value.split(",")
            }
            if not requested <= _ALLOWED_NAMES:
                raise web.HTTPForbidden()
            response = await handler(request)
        elif token and request.path != "/health":
            values = request.headers.getall("Authorization", [])
            if len(values) != 1 or not hmac.compare_digest(
                values[0].encode("utf-8", "replace"), ("Bearer " + token).encode("utf-8")
            ):
                response = web.Response(status=401, headers={"WWW-Authenticate": "Bearer"})
            else:
                response = await handler(request)
        else:
            response = await handler(request)
        if origin:
            response.headers["Vary"] = "Origin"
            if origins:
                response.headers["Access-Control-Allow-Origin"] = origin
        return response

    app = web.Application(middlewares=[authentication], client_max_size=MAX_BODY, handler_args={"auto_decompress": False})

    async def options(request):
        return web.Response(status=204, headers={
            "Access-Control-Allow-Headers": ", ".join(_ALLOWED_HEADERS),
            "Access-Control-Allow-Methods": "POST",
            "Access-Control-Max-Age": "600",
        })

    async def health(request):
        return web.json_response({"status": "ok", "server": SERVER_NAME})

    async def mcp(request):
        if request.content_type != "application/json":
            return web.Response(status=415)
        versions = request.headers.getall("MCP-Protocol-Version", [])
        if len(versions) > 1 or (versions and versions[0] not in SUPPORTED):
            return web.Response(status=400, text="Unsupported MCP version")
        try:
            message = parse(await request.read())
        except Closed:
            return web.json_response(rpc_error(-32700, "Parse error"), status=400)
        # The supported MCP revisions use a single message per POST.
        response = await handle_message(message, versions[0] if versions else PROTOCOL_VERSION)
        if response is None:
            return web.Response(status=202)
        return web.json_response(response)

    app.router.add_get("/health", health)
    app.router.add_post("/mcp", mcp)
    app.router.add_options("/mcp", options)
    app.router.add_get("/", health)
    return app


def settings():
    host = os.environ.get("X_SANGAR_HOST", "").strip() or "127.0.0.1"
    raw = os.environ.get("X_SANGAR_PORT") or os.environ.get("PORT") or "8000"
    if not raw.isascii() or not raw.isdigit() or len(raw) > 5 or not 1 <= int(raw) <= 65535:
        raise SystemExit("Invalid utility port")
    if host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("X_SANGAR_TOKEN", "").strip():
        raise SystemExit("X_SANGAR_TOKEN is required when X_SANGAR_HOST is not localhost")
    return host, int(raw)


def entry() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    host, port = settings()
    web.run_app(create_app(), host=host, port=port)


if __name__ == "__main__":
    entry()
