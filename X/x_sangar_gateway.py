"""Protected X-Sangar entry point. Requires an enrolled AR-02 gateway."""
import argparse
import asyncio
import os
from contextlib import AsyncExitStack
from pathlib import Path

from gateway.core.activation import Node
from gateway.core.identity import session
from gateway.core.limits import read, require
from mesh import gateway


async def serve():
    cfg = read(Path("service.json"))
    require(cfg.get("role") == "gateway", "gateway.role_required")
    node = Node()
    require(node.cfg.get("role") == "gateway", "gateway.role_required")
    async with AsyncExitStack() as stack:
        http = await stack.enter_async_context(session(node, node.trust["task"]))
        await gateway(cfg, http, stack)


def entry():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    if not Path("service.json").is_file():
        raise SystemExit("Start in an enrolled AR-02 gateway directory (service.json required).")
    asyncio.run(serve())


if __name__ == "__main__":
    entry()
