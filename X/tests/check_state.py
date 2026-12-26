"""Additional independent consistency checks for the 2.0.1 load fixture."""

import collections
import json
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("requires assertions")
root = Path(sys.argv[1])
reports = json.loads((root / "verified.json").read_bytes())
counts = collections.defaultdict(collections.Counter)
sensitive = set()
pending = {}
times = {}
last = {}
with (root / "chain.jsonl").open() as stream:
    for line in stream:
        record = json.loads(line)
        task = record["task"]
        row = record["event"]
        event, d, state = row["event"], row["details"], row["state"]
        wall, received = times.get(task, (0, 0))
        assert wall <= row["at"] and received <= record["receipt"]["received_ns"]
        times[task] = row["at"], record["receipt"]["received_ns"]
        assert (task in pending) == (event in ("result", "operator.reconciled"))
        if event == "dispatch":
            assert d["grant"] is None
            assert not (task in sensitive and d["tool"] == "mail__send_email")
            counts[task][d["tool"]] += 1
            pending[task] = dict(tool=d["tool"], binding=d["binding"])
            if d["tool"] == "crm__read_crm":
                sensitive.add(task)
        elif event == "result":
            assert pending.pop(task) == dict(tool=d["tool"], binding=d["binding"])
        elif event == "operator.reconciled":
            assert d["confirmed_head"] == row["prev"]
            pending.pop(task)
            sensitive.add(task)
        assert type(state["sensitive"]) is bool and state["sensitive"] == (
            task in sensitive
        )
        assert state["calls_by_tool"] == dict(counts[task])
        assert state["total_calls"] == sum(counts[task].values())
        assert state["approval_requests"] == 0 and state["approval"] is None
        assert state["pending"] == (task in pending) and state[
            "operation"
        ] == pending.get(task)
        last[task] = state
if (root/"crash-hold.json").exists():
    assert set(pending)=={"fence"} and pending["fence"]["tool"]=="mail__send_email"
    assert reports["fence"]==json.loads((root/"crash-hold.json").read_bytes())
    assert reports["fence"]["state"]["total_calls"]==1 and reports["fence"]["state"]["activation"]["receipt_digest"]
else:assert not pending
assert last == {k: v["state"] for k, v in reports.items()}
print(
    len(last),
    "task states reconstructed,",
    sum(sum(x.values()) for x in counts.values()),
    "dispatches accounted",
)
