"""Local journal owner and separate gateway, exercised against the same receivers."""

import os, subprocess, sys, json
from cluster import ROOT, APP, check
import cluster as lab
from gateway.core.activation import token
from gateway.core.canonical import digest


def operator(action, *args):
    path = ROOT / "ledger"
    env = dict(os.environ, AEGIS_AUDIT_KEY=(path / "journal.key").read_text())
    return subprocess.check_output(
        [sys.executable, APP / "aegis.py", action, path, "flow", *args],
        env=env,
        cwd=path,
    )


def prepare(test):
    test.write(ROOT / "ledger/inspection-flow.json", dict(snapshot=test.snap))
    operator("init")
    result = json.loads(operator("inspect"))
    assert result["snapshot"] == test.snap
    operator("review", "--accept", digest(test.snap))


async def run(test):
    check(
        "local protected call",
        await test.call("g1", "flow", lab.mail, "first") == "Received",
    )
    check(
        "local sensitive source",
        (await test.call("g2", "flow", lab.read)).startswith("PRIVATE"),
    )
    lab.stop("ledger")
    report = json.loads(operator("verify"))
    check(
        "sealed local classification and counter",
        report["state"]["sensitive"] and report["state"]["total_calls"] == 2,
    )
    await test.start("ledger")
    check(
        "restart preserves restrictive state",
        await test.call("g1", "flow", lab.mail, "second") == lab.blocked
        and lab.receipts() == ["first"],
    )
    anchor = ROOT / "ledger/anchors/flow"
    original = anchor.read_bytes()
    anchor.write_text(report["head"])
    check(
        "local anchor rollback", await test.call("g1", "flow", lab.pub) != "Open Monday"
    )
    anchor.write_bytes(original)
    check(
        "intact anchor positive",
        await test.call("g2", "flow", lab.pub) == "Open Monday",
    )
