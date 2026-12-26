"""Lab-only offline audit reconciliation. NEVER bring production secrets into an evidence bundle."""
import sqlite3,hmac,hashlib,sys,json
from pathlib import Path
if not __debug__:raise RuntimeError("verification requires assertions")
root=Path(sys.argv[1])
expected=json.loads((root/"verified.json").read_text())
def read_db(role):
    db=sqlite3.connect((root/role/"events.db").resolve().as_uri()+"?mode=ro",uri=True)
    yield from db.execute("SELECT task,seq,head,doc FROM events ORDER BY task,seq")

def pairs():
    for left,right in zip(read_db("ledger"),read_db("witness"),strict=True):
        assert left[:3]==right[:3]
        yield dict(task=left[0],seq=left[1],head=left[2],event=json.loads(left[3]),
                   receipt=json.loads(right[3]))

full=(root/"ledger/ledger.key").is_file()
if full:
    key=(root/"ledger/ledger.key").read_bytes()
    key=hmac.digest(key,b"X-Aegis/2.0.1/ledger","sha256")
    with (root/"chain.jsonl").open("w") as f:
        for event in pairs():print(json.dumps(event,separators=(",",":")),file=f)
heads={}
with (root/"chain.jsonl").open() as f:
    for count,line in enumerate(f,1):
        data=json.loads(line)
        t,n,head=data["task"],data["seq"],data["head"]
        doc=data["event"]
        last,prev=heads.get(t,(0,""))
        assert last+1==n==doc["seq"] and doc["task"]==t
        assert data["receipt"]["prev"]==doc["prev"]==prev
        if full:
            encoded=json.dumps(doc,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode()
            assert hmac.compare_digest(hmac.new(key,encoded,hashlib.sha256).hexdigest(),head)
        heads[t]=(n,head)
assert heads=={t:(x["seq"],x["head"]) for t,x in expected.items()}
print(count,"records matched across",len(heads),"tasks. HMAC verified:",full)
