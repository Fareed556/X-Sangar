"""Account for decisions and missing operations even when a stage fails."""

import collections, json, sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("enable assertions")
path = Path(sys.argv[1])


def rows(name):
    return [json.loads(line) for line in (path / name).read_text().splitlines()]


reports = json.loads((path / "summary.json").read_text())
assert [s["stage"] for s in reports] == [
    "c1",
    "c8",
    "c32",
    "c64",
    "c128",
    "hot",
    "soak",
]
assert [s["clients"] for s in reports]==[1,8,32,64,128,64,16]
assert [s["requests"] for s in reports[:-1]]==[128,512,1024,1280,1536,256]
assert reports[-1]["seconds"]>=60 and reports[-1]["requests"]>0
calls = rows("requests.jsonl")
arrived = [r["args"]["body"] for r in rows("mail/received.jsonl") if "tool" in r]
if sys.argv[2:] == ["cluster"]:
    assert arrived[:4] == ["clean", "Monday", "restored", "in-flight"]
    arrived = arrived[4:]
else:
    assert len(sys.argv) == 2
assert (
    len({r["id"] for r in calls}) == len(calls) == sum(r["requests"] for r in reports)
)
assert len(set(arrived)) == len(arrived)
assert set(arrived) == {r["id"] for r in calls if r["result"] == "Received"}
for c in calls:
    expected = "Received" if int(c["task"][4:]) % 2 == 0 else "flow.sensitive_to_sink"
    assert c["expected"] == expected
    if expected != "Received":
        assert c["id"] not in arrived
for s in reports:
    group = [r for r in calls if r["id"].startswith(s["stage"] + "-")]
    mismatches = collections.Counter(
        r["result"] for r in group if r["expected"] != r["result"]
    )
    assert len(group) == s["requests"] and sum(mismatches.values()) == s["errors"]
    assert s["arrivals"] == sum(x["result"] == "Received" for x in group)
    assert s["denied"] == sum(x["result"] == "flow.sensitive_to_sink" for x in group)
    assert s["missing"] == sum(x["expected"]=="Received" and x["result"]!="Received" for x in group)
    assert all(s[key]==0 for key in ("duplicate","receipt_mismatch","unexpected"))
    assert {x["id"] for x in group}=={f"{s['stage']}-{i}" for i in range(s["requests"])}
    for x in group:
        idx=int(x["id"].split("-")[1])
        lane=0 if s["stage"]=="hot" else idx%32
        assert x["task"]==f"lane{lane}"
        assert x["worker"]=="g"+str(1+((idx//2+idx//32)%2))
    print(s["stage"], len(group), s["arrivals"], "arrivals", dict(mismatches))
print(
    "All observed mail bodies matched acknowledged sends.",
    len(arrived),
    "deliveries.",
    len(calls),
    "requests.",
)
if any(s["errors"] for s in reports):
    raise SystemExit("FAIL: load expectations unmet")
