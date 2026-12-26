"""Exercise the packaged SDK, application, real CLI reviewer, and independent database."""

import asyncio, os, sys, sqlite3
from cluster import ROOT, APP, check
from gateway.core.activation import ORIGIN
from gateway.approval.channel import pending_requests
from gateway.proxy.upstream import client_for, stdio_parameters


async def run(test):
    async def answer(choice):
        queue = ROOT / "g1/queue/guard"
        async with asyncio.timeout(12):
            while not pending_requests(queue):
                await asyncio.sleep(0.05)
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            APP / "aegis.py",
            "answer",
            ROOT / "g1",
            "guard",
            env=dict(os.environ, AEGIS_APPROVAL_KEY=test.approval),
            cwd=ROOT / "reviewer",
            stdin=-1,
            stdout=-1,
        )
        await proc.communicate((choice + "\n").encode())
        assert proc.returncode == 0

    async def examine(client, value, choice):
        args = dict(value=value)
        origin = await test.origin("g1", "guard", "notes__write", args)
        future = asyncio.create_task(
            client.call_tool("notes__write", args, meta={ORIGIN: origin})
        )
        await answer(choice)
        result = await future
        assert result.is_error == (choice != "APPROVE"), result.content
        assert not pending_requests(ROOT / "g1/queue/guard")
        return origin["identity"]["payload"]["operation_id"]

    params = stdio_parameters(
        sys.executable,
        [str(APP / "mesh.py"), "stdio", "guard"],
        env={"AEGIS_APPROVAL_KEY": test.approval},
        cwd=str(ROOT / "g1"),
    )
    async with client_for(params) as client:
        assert any(t.name == "notes__write" for t in (await client.list_tools()).tools)
        check("J discovery has no tool effect", not test.notes())
        ids = [await examine(client, "one", "APPROVE")]
        await examine(client, "denied", "DENY")
        check("J human denial prevents write", test.notes() == ["one"])
        ids.append(await examine(client, "two", "APPROVE"))
        with sqlite3.connect(ROOT / "app/notes.db") as db:
            rows = list(db.execute("SELECT pid,operation FROM notes ORDER BY id"))
        check(
            "J P7 gated long-lived SDK child with matching operation IDs",
            test.notes() == ["one", "two"]
            and len({pid for pid, _ in rows}) == 1
            and [op for _, op in rows] == ids,
        )
    state = (await test.lab.admin("guard", "verify"))["state"]
    check(
        "B5 approval charges and cleanup",
        state["approval_requests"] == 3
        and state["approval"] is None
        and state["calls_by_tool"]["notes__write"] == 2,
    )
