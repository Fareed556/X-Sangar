"""Offline reconciliation of benchmark decisions with disk receipts. Use Python without -O."""
import collections
import json
import math
import sys
from pathlib import Path

if not __debug__:raise RuntimeError("verification requires assertions")
root=Path(sys.argv[1])
def rows(file):
    with (root/file).open() as f:
        for line in f:
            yield json.loads(line)

def read(file):
    return json.loads((root/file).read_text())

requests=list(rows("requests.jsonl"))
calls=[r["args"]["body"] for r in rows("mail/received.jsonl") if r.get("tool")=="send_email"]
controls=["clean","Monday","restored","in-flight"]
assert calls[:4]==controls
ids={r["id"] for r in requests}
assert len(ids)==len(requests)
assert {r["worker"] for r in requests}=={"g1","g2"}
expected=[]
for r in requests:
    if int(r["task"].removeprefix("lane"))%2==0:
        expected.append(r["id"])
        assert r["result"]=="Received"
    else:
        assert r["result"]=="flow.sensitive_to_sink"
assert collections.Counter(calls[4:])==collections.Counter(expected)
summary=read("summary.json")
assert len(summary)==7 and sum(s["requests"] for s in summary)==len(requests)
for s in summary:
    stage=[r for r in requests if r["id"].startswith(s["stage"]+"-")]
    assert len(stage)==s["requests"]
    assert sum(r["result"]=="Received" for r in stage)==s["arrivals"]
    assert s["denied"]+s["arrivals"]==len(stage)
    assert all(s[k]==0 for k in ("errors","missing","duplicate","unexpected","receipt_mismatch"))
    times=sorted(r["ms"] for r in stage)
    for p in (50,95,99):
        assert round(times[math.ceil(len(stage)*p/100)-1],2)==s["p"+str(p)]
    assert abs(len(stage)/s["seconds"]-s["rps"])<0.2
verified=read("verified.json")
assert len(verified)==36
# A committed in-flight effect cannot be unblocked with just an operator head.
assert {t for t,x in verified.items() if x["state"]["pending"]}=={"fence"}
assert verified["fence"]==read("crash-hold.json")
hold=verified["fence"]["state"]
assert hold["activation"]["receipt_digest"] and hold["total_calls"]==1
assert hold["operation"]["tool"]=="mail__send_email"
assert not any(x["state"].get("closing") for x in verified.values())
for i in range(32):
    assert verified["lane"+str(i)]["state"]["sensitive"]==bool(i%2)
print(len(requests),"requests",len(expected),"delivered",len(requests)-len(expected),"blocked")
print(len(verified),"task heads",sum(x["seq"] for x in verified.values()),"events")
print(collections.Counter(x["worker"] for x in requests))
