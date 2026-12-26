"""Real ACK boundaries, stopped process, external hard kill, persistent state comparison."""

import asyncio, os, sqlite3, json, signal, sys, subprocess
from pathlib import Path
from cluster import ROOT, APP, url, check
import cluster as lab
from gateway.core.activation import token, govern
from gateway.core.identity import post
from gateway.core.limits import Closed


def phase(op):
    with sqlite3.connect(ROOT / "auth/registry.db") as db:
        return [
            p["kind"]
            for (raw,) in db.execute("select record from history order by seq")
            if (p := json.loads(raw)["payload"])["op"] == op
        ]


def probe(n, point):
    lab.stop(n)
    p = ROOT / n
    (p / "observe").touch()
    (p / "observed").unlink(missing_ok=True)
    with (p / "stderr.txt").open("ab") as log:
        lab.children[n] = subprocess.Popen(
            [sys.executable, APP / "tests/observe.py", point],
            cwd=p,
            stdout=log,
            stderr=log,
            env=dict(os.environ, PYTHONPATH=str(APP)),
        )


async def stopped(n):
    async with asyncio.timeout(20):
        p = lab.children[n]
        while (
            not (ROOT / n / "observed").is_file()
            or "State:\tT" not in Path(f"/proc/{p.pid}/status").read_text()
        ):
            assert p.poll() is None
            await asyncio.sleep(0.01)
        print("barrier", (ROOT / n / "observed").read_text().strip(), flush=True)


async def run(test):
    check(
        "pre-crash positive",
        await test.call("g1", "guard", lab.mail, "before") == "Received",
    )
    for index, point in enumerate(
        ["CONSUMED", "STARTING", "OUTCOME"] * 3 + ["CONSUMED", "STARTING"]
    ):
        t = "cut" + str(index)
        probe("rx", point)
        await lab.wait("rx")
        body = "marker-" + t
        args = dict(body=body, to="sink@example.invalid")
        orig = await test.origin("g1", t, lab.mail, args)
        op = orig["identity"]["payload"]["operation_id"]
        call = asyncio.create_task(test.send("g1", t, lab.mail, args, orig))
        await stopped("rx")
        assert phase(op)[-1] == point
        if index < 9:
            lab.stop("rx")
        else:
            async with lab.session("admin") as admin:
                rev = govern(
                    test.policy_key,
                    "revoke",
                    dict(
                        tenant="lab",
                        environment="lab",
                        epoch=1,
                        subject=t,
                        serial=index - 8,
                    ),
                )
                assert await post(
                    admin,
                    url("auth") + "/v2/control",
                    dict(verb="revoke", op=op, challenge=token(), params=rev),
                ) == {"revocation": index - 8}
            os.kill(lab.children["rx"].pid, signal.SIGCONT)
        assert await call != "Received"
        if index < 9:
            await test.start("rx")
        current = await lab.admin(t, "verify")
        assert current["state"]["pending"] and current["state"]["total_calls"] == 1
        async with lab.operator.post(
            url("ledger") + "/admin/" + t,
            json=dict(action="reconcile", confirmed_head=current["head"]),
        ) as r:
            assert r.status != 200
        assert await test.send("g1", t, lab.mail, args, orig) != "Received"
        expected = int(point == "OUTCOME" or index == 10)
        trace = phase(op)
        print(t, trace, "observed effects", lab.receipts().count(body), flush=True)
        check(
            ("hard kill" if index < 9 else "revocation then resume")
            + " "
            + point
            + " holds task, prevents replay",
            lab.receipts().count(body) == expected
            and trace.count("CONSUMED") == 1
            and trace.count("STARTING") == int(point != "CONSUMED"),
        )
    lab.stop("rx")
    await test.start("rx")
    check(
        "post-crash positive",
        await test.call("g1", "guard", lab.mail, "after") == "Received",
    )
    lab.stop("ledger")
    await test.start("ledger")
    check(
        "Holds survive task restart",
        all(
            [
                (await lab.admin("cut" + str(i), "verify"))["state"]["pending"]
                for i in range(11)
            ]
        ),
    )
    orig = await test.origin("g1", "guard", lab.pub, {})
    lab.stop("auth")
    await test.start("auth")
    check(
        "old assertion fenced by restart",
        await test.send("g1", "guard", lab.pub, {}, orig) != "Open Monday",
    )
    check(
        "post-restart fresh assertion",
        await test.call("g1", "guard", lab.pub) == "Open Monday",
    )
    probe("auth", "split")
    await lab.wait("auth")
    active = asyncio.create_task(test.origin("g1", "guard", lab.pub, {}))
    await stopped("auth")
    lab.stop("auth")
    try:
        await active
    except Closed:
        pass
    else:
        raise AssertionError("unanchored reply")
    test.launch("auth")
    rc = await asyncio.to_thread(lab.children["auth"].wait, 12)
    check(
        "unanchored write fences authority on restart",
        rc != 0 and "ar.witness" in (ROOT / "auth/stderr.txt").read_text(),
    )
