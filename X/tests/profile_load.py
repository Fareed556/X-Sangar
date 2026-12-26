"""Descriptive diagnostics only. Keep failure totals even on interrupted task validation."""
import collections
import gzip
import json
import sys
from pathlib import Path

def describe(root):
    print(root)
    rows=[json.loads(x) for x in (root/"requests.jsonl").read_bytes().splitlines()]
    errors=[x for x in rows if x["result"]!=x["expected"]]
    print(len(rows),"requests",len(errors),"wrong results",dict(collections.Counter(x["result"] for x in errors)))
    for s in json.loads((root/"summary.json").read_bytes()):
        failed=[x["ms"] for x in errors if x["id"].startswith(s["stage"]+"-")]
        assert len(failed)==s["errors"]
        print(s["stage"],s["requests"],s["arrivals"],s["denied"],s["errors"],s["missing"],
              s["duplicate"],s["unexpected"],s["receipt_mismatch"],"p99",s["p99"],"max",s["worst"],
              "failure range (ms)",(round(min(failed),2), round(max(failed),2)) if failed else None)
    archive=root/"activation.jsonl.gz"
    if not archive.exists():
        archive=root.with_suffix(".jsonl.gz")
    if archive.exists():
        history={}
        counter=collections.Counter()
        peak=collections.Counter()
        spans=[]
        with gzip.open(archive) as f:
            next(f)
            for line in f:
                row=json.loads(line)
                if row[0]!="authority":continue
                p=row[2]["payload"]
                key=p["op"]
                if p["kind"]=="PREPARED":
                    i=p["data"]["intent"]["payload"]
                    if not i["task"].startswith("lane"):continue
                    g=i["gateway_id"]
                    counter[g]+=1
                    peak[g]=max(peak[g],counter[g])
                    history[key]=(i["task"],g,p["at"],[])
                if key in history:
                    task,g,start,timeline=history[key]
                    timeline.append((p["kind"],p["at"]-start))
                    if p["kind"] in ("COMPLETE","CANCELLED"):
                        if p["kind"]=="COMPLETE":spans.append(p["at"]-start)
                        counter[g]-=1
                        del history[key]
        print("lane PREPARED through COMPLETE or cancellation peak",dict(peak),
              "longest completed ms",max(spans,default=None),"unterminated",len(history))
        for task,g,start,timeline in history.values():
            print(task,g,timeline)

if not __debug__:raise RuntimeError("enable assertions")
for name in sys.argv[1:]:
    describe(Path(name))
