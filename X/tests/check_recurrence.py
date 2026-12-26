"""Compare the historical 91 failures with corresponding positions in fresh workloads."""
import collections
import json
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")

def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]

def workload(root):
    calls=rows(root/"requests.jsonl")
    index={x["id"]:x for x in calls}
    assert len(index)==len(calls)
    return index

before=workload(Path(sys.argv[1]))
bad=[x for x in before.values() if x["result"]!=x["expected"]]
assert len(bad)==91 and all(x["result"]=="HTTP503" and x["expected"]=="Received" and x["ms"]>=20000 for x in bad)
assert collections.Counter(x["id"].split("-")[0] for x in bad)=={"c128":7,"hot":84}
for arg in sys.argv[2:]:
    root=Path(arg)
    fresh=workload(root)
    arrivals=collections.Counter(x["args"]["body"] for x in rows(root/"mail/received.jsonl") if "tool" in x)
    for item in bad:
        msg=item["id"]
        result=fresh[msg]
        assert all(item[key]==result[key] for key in ("worker","task","expected"))
        assert result["result"]==item["expected"] and arrivals[msg]==1,msg
    print(arg,len(bad),"matching workload positions had one acknowledgment and one observation each")
