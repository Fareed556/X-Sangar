from x_sangar_mcp import create_app, tool_result


def test_echo_tool():
    result = tool_result("echo", {"text": "hello"})
    assert result["isError"] is False
    assert result["content"][0]["text"] == "hello"


def test_sha256_tool():
    result = tool_result("sha256", {"text": "hello"})
    assert result["content"][0]["text"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_app_routes():
    app = create_app()
    assert any(route.canonical == "/mcp" for route in app.router.routes())
    assert any(route.canonical == "/health" for route in app.router.routes())
