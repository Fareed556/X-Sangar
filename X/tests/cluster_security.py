"""Extra two-gateway regressions using only cluster.py's disposable mTLS lab."""

import asyncio
import json
import os
import secrets
import sqlite3

import aiohttp
import cluster as lab
import activation
import subprocess,sys
from contextlib import AsyncExitStack

from gateway.approval.channel import pending_requests, record_decision
from gateway.approval.gate import APPROVE, verification_key
from gateway.core.canonical import digest

if not __debug__:
    raise RuntimeError("requires assertions")
check = lab.check
mail = lab.mail
root = lab.ROOT
key = secrets.token_hex(32)


def launch(name):
    activation.launch(name)

async def restart(name):
    if name in lab.children:
        lab.stop(name)
    launch(name)
    await lab.wait(name)


async def pending(queue):
    async with asyncio.timeout(12):
        while not (requests := pending_requests(queue)):
            await asyncio.sleep(0.01)
        return requests[0]


async def rejected(task, message):
    async with lab.session("g1") as peer:
        async with peer.ws_connect(lab.url("ledger") + "/tx/" + task) as ws:
            await ws.receive_json()
            await ws.send_json(message)
            frame = await ws.receive(timeout=5)
            assert frame.type == aiohttp.WSMsgType.CLOSE and frame.data == 1011, frame


async def run():
    activation.mode="controls"
    clock=asyncio.create_task(activation.renew())
    try:
        async with AsyncExitStack() as stack:
            await activation.bootstrap(stack)
            await exercise(activation.snap,lab.http)
    finally:clock.cancel()

async def exercise(snap,http):
        q = root / "g1/queue/flow"
        await rejected("flow", dict(snapshot=dict(snap, policy={})))
        check(
            "unreviewed activation refused",
            (await lab.admin("flow", "verify"))["seq"] == 1,
        )
        for raw in (
            b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}',
            b'{"jsonrpc":"2.0","method":"tools/call","params":[],"id":2}',
            b'{"jsonrpc":"2.0","method":"ping","id":NaN}',
        ):
            async with http.post(
                lab.url("g1") + "/mcp/flow",
                data=raw,
                headers={"Content-Type": "application/json"},
            ) as r:
                assert r.status == 400
        check(
            "malformed mTLS RPCs leave task unchanged",
            (await lab.admin("flow", "verify"))["seq"] == 1,
        )
        values = await asyncio.gather(
            *(lab.call("g" + str(i % 2 + 1), "guard", lab.pub) for i in range(8))
        )
        check(
            "parallel per-tool cap across replicas",
            values.count("Open Monday") == 1 and values.count("deny.limit.tool") == 7,
        )
        for msg in (
            dict(event="listed", state={}, details={"count": 0}, proof=None),
            dict(
                event="dispatch",
                details=dict(tool=mail, binding=digest(0), grant=None),
                proof=None,
            ),
            dict(
                event="result",
                details=dict(tool=mail, binding=digest(0), failed=False),
                proof=None,
            ),
        ):
            await rejected("guard", msg)
        check(
            "state injection, no-grant dispatch and stray result rejected",
            (await lab.admin("guard", "verify"))["state"]["total_calls"] == 1,
        )
        async with lab.session("client") as long_client:
            async with aiohttp.ClientSession(
                connector=long_client.connector,
                connector_owner=False,
                timeout=aiohttp.ClientTimeout(total=180),
            ) as client:
                send = asyncio.create_task(
                    lab.call("g1", "flow", mail, "first", client)
                )
                req = await pending(q)
                await asyncio.sleep(96)
                from gateway.approval.gate import Grant
                # Dedicated reviewer process has the reviewer-only signer.
                answer=await asyncio.create_subprocess_exec(sys.executable,lab.APP/"tests/review_once.py",q,req.request_id,cwd=root/"reviewer",
                    stdout=-1,env=dict(os.environ,AEGIS_APPROVAL_KEY=activation.approval,PYTHONPATH=str(lab.APP)))
                raw,_=await answer.communicate()
                assert answer.returncode==0
                grant=Grant(**json.loads(raw))
                check(
                    "live approval after 96s",
                    await send == "Received" and lab.receipts() == ["first"],
                )

        check("success spool removed", not list(q.rglob("*.json")))
        await restart("ledger")
        async with lab.session("operator") as op2:
            lab.operator = op2
            current = await lab.admin("flow", "verify")
            check(
                "persistent session accounting",
                current["state"]["total_calls"] == 1
                and current["state"]["approval_requests"] == 1,
            )
            with sqlite3.connect(root / "ledger/events.db") as db:
                original = json.loads(
                    db.execute(
                        "SELECT doc FROM events WHERE task='flow' AND seq=3"
                    ).fetchone()[0]
                )
            pending_data = original["details"]
            assert pending_data["request_id"] == grant.request_id
            await rejected(
                "flow", dict(event="pending", details=pending_data, proof=None)
            )
            check(
                "live request ID replay after ledger restart rejected",
                (await lab.admin("flow", "verify"))["seq"] == current["seq"],
            )
            q2 = root / "g2/queue/flow"
            second = asyncio.create_task(lab.call("g2", "flow", mail, "second"))
            req2 = await pending(q2)
            from dataclasses import asdict

            lab.dump(q2 / "decisions" / (req2.request_id + ".json"), asdict(grant))
            check(
                "prior approval rejected on peer",
                await second == "approval.wrong_request"
                and not list(q2.rglob("*.json")),
            )
            await lab.admin("flow", "review", digest=digest(snap))
            check(
                "review preserves exhausted budget",
                await lab.call("g1", "flow", mail, "third") == "deny.approval_budget",
            )
            in_progress = asyncio.create_task(lab.call("g1", "fence", mail, "kill"))
            orphan = root / "g1/queue/fence"
            await pending(orphan)
            lab.stop("g1")
            try:
                await in_progress
                raise AssertionError("gateway unexpectedly replied")
            except aiohttp.ClientError:
                pass
            await restart("g1")
            check("startup removes crash orphan", not list(orphan.rglob("*.json")))
            check(
                "abandoned approval charged on peer",
                await lab.call("g2", "fence", lab.pub) == "Open Monday"
                and (await lab.admin("fence", "verify"))["state"]["approval_requests"]
                == 1,
            )
            check("no extra backend receipts", lab.receipts() == ["first"])
            with sqlite3.connect(root / "ledger/events.db") as db:
                db.execute(
                    "UPDATE events SET grant_id=NULL WHERE task='flow' AND grant_id IS NOT NULL"
                )
                assert db.total_changes == 1
            check(
                "out-of-band grant index mutation fences writer",
                await lab.call("g2", "flow", lab.pub) == "dependency.failure",
            )
            lab.stop("ledger")
            launch("ledger")
            async with asyncio.timeout(25):
                while lab.children["ledger"].poll() is None:
                    await asyncio.sleep(0.05)
            check(
                "startup refuses corrupt grant index",
                lab.children["ledger"].returncode != 0
                and "grant" in (root / "ledger/stderr.txt").read_text(),
            )


if __name__ == "__main__":
    try:
        asyncio.run(run())
    finally:
        for name in list(lab.children):
            lab.stop(name)
