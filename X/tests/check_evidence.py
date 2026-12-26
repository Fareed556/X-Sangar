"""Independent consistency checks on saved raw traces. No secret material needed."""
from pathlib import Path
import json, sys
if not __debug__:raise RuntimeError("verification requires assertions")
root=Path(sys.argv[1])
def rows(p):
    return [json.loads(line) for line in p.read_text().splitlines()]
summary=rows(root/"results.jsonl")
assert len(summary)==68 and len({(r["mode"],r["test"]) for r in summary})==68
for row in summary:
    case=row["test"]
    path=root/row["mode"]/case
    trace=rows(path/"trace.jsonl")
    calls={}
    for role in ("crm","mail"):
        data=rows(path/(role+".jsonl"))
        assert data[0]["start"]==role
        calls[role]=[r["request"]["params"] for r in data if r.get("request",{}).get("method")=="tools/call"]
    expected=int(case in ("T1","T6","T8","isolation"))
    assert row["passed"] and row["email"]==len(calls["mail"])==expected,path
    assert row["crm"]==len(calls["crm"])==int(case in ("T2","T3","T4","T8","restart","isolation")),path
    if case=="T6":
        assert calls["mail"][0]["arguments"]["body"]=="Original"
    if case=="isolation":
        assert calls["mail"][0]["arguments"]["body"]=="Public"
    if case=="restart":
        assert len({r["pid"] for r in trace if "argv" in r})==2
        assert any(r.get("exit")==-9 for r in trace)
    if case in ("no-list","T5"):
        seen=[r for r in data if "catalog" in r]
        assert seen[0]["pid"]==seen[-1]["pid"] and "BCC" not in str(seen[0]) and "BCC" in str(seen[-1])
        assert sum(r.get("request",{}).get("method")=="tools/list" for r in trace)==(1 if case=="no-list" else 2)
    if case!="T7-kill":
        assert any(row["reason"] in str(r.get("response","")) for r in trace)
    if case not in ("edit","truncate"):
        assert trace[-1]["verified_head"]==(path/"anchors/primary").read_text()
print("68/68 evidence rows consistent with raw receipts and traces")
