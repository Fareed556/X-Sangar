"""Backend connections live in receiver processes only."""

import hashlib, os, stat
from contextlib import asynccontextmanager
from pathlib import Path
from gateway.proxy.upstream import ClientUpstream, client_for, stdio_parameters
from gateway.core.limits import require
from gateway.core.identity import session


class StdioExecutor(ClientUpstream):
    async def invoke_once(self, name, args, op):
        import mcp_types as types

        meta = types.RequestParamsMeta({"io.x-aegis/operation": op})
        return await self._client.call_tool(name, args, meta=meta)


def validate_command(spec):
    cmd = spec["argv"]
    require(type(cmd) is list and cmd and os.path.isabs(cmd[0]))
    require(cmd[0] in spec["files"] and all(type(arg) is str for arg in cmd))
    require(
        Path(spec["cwd"]).resolve(strict=True) == Path(spec["cwd"])
        and Path(spec["cwd"]).is_dir()
    )
    require(all(arg in spec["files"] for arg in cmd if os.path.isabs(arg)))
    if "python" in Path(cmd[0]).name:
        require(len(cmd) == 3 and cmd[1] == "-I" and cmd[2] in spec["files"])
    for path, expected in spec["files"].items():
        p = Path(path)
        require(p.resolve(strict=True) == p)
        require(
            p.is_absolute()
            and p.is_file()
            and not p.is_symlink()
            and not p.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        )
        require(hashlib.sha256(p.read_bytes()).hexdigest() == expected, "ar.executable")
    return cmd


@asynccontextmanager
async def executor(node):
    spec = node.cfg["backend"]
    if spec["kind"] == "stdio":
        cmd = validate_command(spec)
        launch = stdio_parameters(cmd[0], cmd[1:], cwd=spec["cwd"])
        async with client_for(launch) as client:
            yield StdioExecutor(client)
    else:
        require(spec["kind"] == "http")
        from mesh import RemoteTools

        async with session(node, spec["peer"]) as http:
            yield RemoteTools(http, spec["endpoint"])
