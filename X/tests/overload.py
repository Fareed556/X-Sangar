"""Preserve an unsuccessful run. Observed heads never count as operator verification."""
import collections
import gzip
import hashlib
import hmac
import json
import sqlite3
import sys
from pathlib import Path
from check_activation import export

if not __debug__:
    raise RuntimeError("enable assertions")
root, dest = map(Path, sys.argv[1:])
dest.mkdir()
for name in ("summary.json","requests.jsonl","crash-hold.json","verified.json"):
    if (root/name).exists():
        (dest/name).write_bytes((root/name).read_bytes())
calls = [json.loads(x) for x in (dest/"requests.jsonl").read_bytes().splitlines()]
with (dest/"mail.jsonl").open("wb") as file:
    for line in (root/"mail/received.jsonl").open("rb"):
        if "tool" in json.loads(line):
            file.write(line)
arrived = [json.loads(x)["args"]["body"] for x in (dest/"mail.jsonl").read_bytes().splitlines()]
if (dest/"crash-hold.json").exists():
    assert arrived[:4] == ["clean","Monday","restored","in-flight"]
    arrived = arrived[4:]
sent = {r["id"] for r in calls if r["result"]=="Received"}
expected = {r["id"] for r in calls if r["expected"]=="Received"}
print("observations", len(calls), "failures",collections.Counter(r["result"] for r in calls if r["result"]!=r["expected"]))
print("missing",len(expected-set(arrived)),"unacknowledged",sorted(set(arrived)-sent),
    "ack without receipt",sorted(sent-set(arrived)), "duplicates",len(arrived)-len(set(arrived)),
    "unexpected",sorted(set(arrived)-expected))
def rows(role):
    db=sqlite3.connect((root/role/"events.db").resolve().as_uri()+"?mode=ro",uri=True)
    return db.execute("select task,seq,head,doc from events order by task,seq")
heads={}
key=hmac.digest((root/"ledger/ledger.key").read_bytes(),b"X-Aegis/2.0.1/ledger","sha256")
with gzip.open(dest/"chain.jsonl.gz","wt",compresslevel=3) as out:
    for count,(left,right) in enumerate(zip(rows("ledger"),rows("witness"),strict=True),1):
        assert left[:3]==right[:3]
        task,n,head,raw=left
        doc=json.loads(raw)
        receipt=json.loads(right[3])
        prev=heads.get(task,dict(seq=0,head=""))
        assert prev["seq"]+1==n==doc["seq"] and prev["head"]==doc["prev"]==receipt["prev"]
        assert task==doc["task"]
        assert hmac.compare_digest(hmac.new(key,json.dumps(doc,sort_keys=True,separators=(",",":")).encode(),hashlib.sha256).hexdigest(),head)
        heads[task]=dict(seq=n,head=head,state=doc["state"])
        print(json.dumps(dict(task=task,seq=n,head=head,event=doc,receipt=receipt),separators=(",",":")),file=out)
print(count,"keyed event and witness pairs. Offline observations only.")
(dest/"observed-heads.json").write_text(json.dumps(heads))
print("pending",sorted(t for t,x in heads.items() if x["state"]["pending"]))
for g in ("g1","g2"):
    waits=[line for line in (root/g/"stderr.txt").read_text().splitlines() if line.startswith("admission.")]
    (dest/(g+"-waits.txt")).write_text("\n".join(waits))
    print(g,collections.Counter(x.split()[0] for x in waits))
export(root,dest/"activation.jsonl.gz")
