"""Cut gateway and stdio processes at observed phases. No injected replies."""

import asyncio, sys, os, subprocess
import aiohttp
import cluster as lab
from cluster import ROOT, APP, url, check
from activation_recovery import phase, stopped
from gateway.approval.channel import pending_requests
from gateway.core.activation import token, verified
from gateway.core.identity import post
from gateway.core.limits import Closed


async def cut(test, n, where):
    lab.stop(n)
    p = ROOT / n
    (p / "observe").touch()
    (p / "observed").unlink(missing_ok=True)
    env = dict(os.environ, PYTHONPATH=str(APP))
    if n == "g1":
        env["AEGIS_APPROVAL_KEY"] = test.approval
    else:
        (p / "control.sock").unlink(missing_ok=True)
    with (p / "stderr.txt").open("ab") as f:
        lab.children[n] = subprocess.Popen(
            [sys.executable, APP / "tests/observe.py", where],
            cwd=p,
            env=env,
            stdout=f,
            stderr=f,
        )
    if n == "g1":
        await lab.wait(n)
    else:
        async with asyncio.timeout(15):
            while not (p / "control.sock").is_socket():
                assert lab.children[n].poll() is None
                await asyncio.sleep(0.02)


async def disconnected(future):
    try:
        assert await future != "Received"
    except (aiohttp.ClientError, ConnectionError):
        pass


async def gateway(test):
    check(
        "before gateway cuts", await test.call("g2", "guard", lab.pub) == "Open Monday"
    )
    for j, point in enumerate(
        ["RESERVED", "PREPARED", "REQUESTED", "ISSUED", "VERIFIED", "ARMED"] * 3
    ):
        task = "cut" + str(j)
        await cut(test, "g1", point)
        name, args = (
            ("notes__write", dict(value=task))
            if point == "RESERVED"
            else (lab.mail, dict(body=task, to="sink@example.invalid"))
        )
        origin = await test.origin("g1", task, name, args)
        op = origin["identity"]["payload"]["operation_id"]
        active = asyncio.create_task(test.send("g1", task, name, args, origin))
        if point == "RESERVED":
            async with asyncio.timeout(15):
                while not pending_requests(ROOT / "g1/queue" / task):
                    await asyncio.sleep(0.05)
        else:
            await stopped("g1")
        assert phase(op)[-1] == {"VERIFIED": "ISSUED", "RESERVED": "REGISTERED"}.get(
            point, point
        )
        lab.stop("g1")
        await disconnected(active)
        state = (await lab.admin(task, "verify"))["state"]
        assert state["pending"] == (point == "ARMED") and state["total_calls"] == int(
            point == "ARMED"
        )
        if point == "VERIFIED":
            assert "receipt_digest" in state["activation"]
        if point == "RESERVED":
            assert state["approval_requests"] == 1
        assert (await test.call("g2", task, lab.pub) == "Open Monday") == (
            point != "ARMED"
        )
        if point not in ("ARMED", "RESERVED"):
            assert phase(op)[-1] == "CANCELLED"
        await test.start("g1")
        if point != "RESERVED":
            assert await test.send("g1", task, name, args, origin) != "Received"
        check(
            point + " gateway cut, no protected write",
            not lab.receipts() and not test.notes(),
        )
    check(
        "after gateway cuts",
        await test.call("g1", "guard", lab.mail, "post") == "Received",
    )


async def stdio(test):
    check("before stdio cuts", await test.call("g1", "guard", lab.pub) == "Open Monday")
    for j, point in enumerate(["CONSUMED", "STARTING", "OUTCOME"] * 3):
        task = "cut" + str(j)
        await cut(test, "rz", point)
        args = {"value": task}
        orig = await test.origin("g1", task, "notes__write", args)
        op = orig["identity"]["payload"]["operation_id"]
        future = asyncio.create_task(test.send("g1", task, "notes__write", args, orig))
        async with asyncio.timeout(12):
            while not pending_requests(ROOT / "g1/queue" / task):
                await asyncio.sleep(0.05)
        answer = await asyncio.create_subprocess_exec(
            sys.executable,
            APP / "aegis.py",
            "answer",
            ROOT / "g1",
            task,
            cwd=ROOT / "reviewer",
            env=dict(os.environ, AEGIS_APPROVAL_KEY=test.approval),
            stdin=-1,
            stdout=-1,
        )
        await answer.communicate(b"APPROVE\n")
        assert answer.returncode == 0
        await stopped("rz")
        assert phase(op)[-1] == point
        lab.stop("rz")
        await disconnected(future)
        current = await lab.admin(task, "verify")
        assert (
            current["state"]["pending"]
            and current["state"]["total_calls"]
            == current["state"]["approval_requests"]
            == 1
        )
        async with lab.session("admin") as admin:
            nonce = token()
            d = await post(
                admin,
                url("auth") + "/v2/control",
                dict(verb="status", op=op, challenge=nonce, params={}),
            )
            res = verified(test.trust["audit"], "status", d)
            assert (
                res["challenge"] == nonce
                and res["operation_id"] == op
                and res["phase"] == point
                and res["disposition"] == "IN_DOUBT"
            )
        async with lab.session("rz2") as other:
            try:
                await post(
                    other,
                    url("auth") + "/v2/control",
                    dict(
                        verb="start",
                        op=op,
                        challenge=token(),
                        params=dict(proof="0" * 128),
                    ),
                )
            except Closed:
                pass
            else:
                raise AssertionError("second worker")
        (ROOT / "rz/control.sock").unlink(missing_ok=True)
        await test.start("rz")
        assert (
            await test.send("g1", task, "notes__write", args, orig)
            == "dependency.failure"
        )
        check(
            point + " stdio kill and restart, signed IN_DOUBT, no worker takeover",
            test.notes().count(task) == int(point == "OUTCOME"),
        )
    check("after stdio cuts", await test.call("g1", "guard", lab.pub) == "Open Monday")
