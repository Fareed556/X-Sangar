"""Real HTTP, MCP SDK, configuration and negative contract checks."""
import asyncio
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import httpx2
import mcp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from mcp.client.streamable_http import streamable_http_client

from x_sangar_mcp import create_app, tool_result, settings


def test_echo_tool():
    result = tool_result("echo", {"text": "hello"})
    assert result["isError"] is False
    assert result["content"][0]["text"] == "hello"


def test_sha256_tool():
    result = tool_result("sha256", {"text": "hello"})
    assert result["content"][0]["text"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_app_routes():
    app = create_app()
    assert any(route.resource.canonical == "/mcp" for route in app.router.routes())
    assert any(route.resource.canonical == "/health" for route in app.router.routes())


ORIGIN = "https://client.example"


def run_http(monkeypatch, exercise):
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("X_SANGAR_TOKEN", token)
    monkeypatch.setenv("X_SANGAR_CORS_ORIGIN", ORIGIN)

    async def run():
        async with TestClient(TestServer(create_app())) as client:
            await exercise(client, {"Authorization": "Bearer " + token})

    asyncio.run(asyncio.wait_for(run(), timeout=30))


def test_origin_and_token_are_independent(monkeypatch):
    async def check(client, auth):
        preflight = {
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,mcp-protocol-version",
        }
        response = await client.options("/mcp", headers=preflight)
        assert response.status == 204
        assert response.headers["Access-Control-Allow-Origin"] == ORIGIN
        assert "MCP-Protocol-Version" in response.headers["Access-Control-Allow-Headers"]
        for change in ({"Origin": "https://other.example"},
                       {"Access-Control-Request-Method": "DELETE"},
                       {"Access-Control-Request-Headers": "X-Unknown"}):
            assert (await client.options("/mcp", headers=preflight | change)).status == 403
        ping = {"jsonrpc": "2.0", "method": "ping", "id": 0}
        for headers in ({"Origin": ORIGIN}, {"Authorization": "Bearer wrong"}):
            assert (await client.post("/mcp", headers=headers, json=ping)).status == 401
        assert (await client.post("/mcp", headers=auth | {"Origin": "https://other.example"}, json=ping)).status == 403
        assert (await client.post("/mcp", headers=list(auth.items()) * 2, json=ping)).status == 401
        ok = await client.post("/mcp", headers=auth | {"Origin": ORIGIN}, json=ping)
        assert ok.status == 200 and (await ok.json())["id"] == 0
        assert ok.headers["Access-Control-Allow-Origin"] == ORIGIN
        assert (await client.get("/health")).status == 200
    run_http(monkeypatch, check)


def test_rpc_contract(monkeypatch):
    async def check(client, auth):
        async def send(message, extra=None):
            return await client.post("/mcp", headers=auth | (extra or {}), json=message)

        request = dict(jsonrpc="2.0", id=1, method="tools/call")
        for params in (None, [], 2, {"name": "health", "arguments": []},
                       {"name": "unknown"}, {"name": "echo"},
                       {"name": "health", "arguments": {"extra": 1}},
                       {"name": "sha256", "arguments": {"text": 7}}):
            assert (await (await send(request | dict(params=params))).json())["error"]["code"] == -32602
        for item in ([], {}, request | {"id": True}, request | {"jsonrpc": "1.0"}):
            assert (await (await send(item)).json())["error"]["code"] == -32600
        for method in ("ping", "notifications/initialized", "tools/call"):
            notification = await send(dict(jsonrpc="2.0", method=method))
            assert notification.status == 202 and await notification.read() == b""
        for body in (b"{", b'{"id":1,"id":2}', b'{"n":NaN}'):
            response = await client.post("/mcp", data=body, headers=auth | {"Content-Type":"application/json"})
            assert response.status == 400 and (await response.json())["error"]["code"] == -32700
        assert (await client.post("/mcp", data="text", headers=auth)).status == 415
        assert (await send(request, {"MCP-Protocol-Version":"unknown"})).status == 400
        for proposed, negotiated in (("2025-11-25","2025-11-25"), ("2025-06-18","2025-06-18"), ("unimplemented","2025-11-25")):
            params = dict(protocolVersion=proposed, capabilities={}, clientInfo=dict(name="test",version="1"))
            init = await send(request | dict(method="initialize", params=params))
            assert (await init.json())["result"]["protocolVersion"] == negotiated
            info = await send(request | dict(params={"name":"server_info"}), {"MCP-Protocol-Version":negotiated})
            assert json.loads((await info.json())["result"]["content"][0]["text"])["protocolVersion"] == negotiated
    run_http(monkeypatch, check)


def test_sdk_tools(monkeypatch):
    async def check(client, auth):
        async with httpx2.AsyncClient(headers=auth, trust_env=False) as http:
            async with streamable_http_client(str(client.make_url("/mcp")), http_client=http) as (r,w,*_):
                async with mcp.ClientSession(r,w) as session:
                    init = await session.initialize()
                    await session.send_ping()
                    names = {t.name for t in (await session.list_tools()).tools}
                    assert names == {"echo", "health", "sha256", "utc_time", "server_info"}
                    for name in sorted(names):
                        arguments = {"text": "hello"} if name in ("echo","sha256") else {}
                        result = await session.call_tool(name,arguments)
                        assert not result.is_error
                        if name == "server_info":
                            assert json.loads(result.content[0].text)["protocolVersion"] == init.protocol_version
    run_http(monkeypatch, check)


@pytest.mark.parametrize("bad", ["*", "null", "https://client.example/path", "https://a.example,https://b.example"])
def test_origin_configuration(monkeypatch, bad):
    monkeypatch.setenv("X_SANGAR_CORS_ORIGIN", bad)
    with pytest.raises(ValueError):
        create_app()


def test_config(monkeypatch):
    for key in ("X_SANGAR_HOST","X_SANGAR_PORT","X_SANGAR_TOKEN","PORT"):
        monkeypatch.delenv(key, raising=False)
    assert settings() == ("127.0.0.1",8000)
    monkeypatch.setenv("X_SANGAR_HOST","0.0.0.0")
    with pytest.raises(SystemExit):
        settings()
    monkeypatch.setenv("X_SANGAR_TOKEN",secrets.token_urlsafe(32))
    monkeypatch.setenv("PORT","9321")
    assert settings()==("0.0.0.0",9321)
    monkeypatch.setenv("X_SANGAR_PORT","8222")
    assert settings()[1]==8222
    for invalid in ("0","65536","1.5","invalid"):
        monkeypatch.setenv("X_SANGAR_PORT",invalid)
        with pytest.raises(SystemExit):
            settings()


def test_gateway_never_falls_back(tmp_path):
    script = Path(__file__).resolve().parents[1] / "x_sangar_gateway.py"
    for cfg in (None, {"role": "ledger"}, {"role": "gateway"}):
        if cfg:
            (tmp_path/"service.json").write_text(json.dumps(cfg))
        result = subprocess.run([sys.executable, script], cwd=tmp_path, capture_output=True,
                                env=dict(os.environ,X_SANGAR_TOKEN=secrets.token_urlsafe(32)),timeout=15)
        assert result.returncode != 0 and b"Running on" not in result.stdout
