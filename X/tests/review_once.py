"""Sign only the named disposable regression request as the enrolled lab reviewer."""
from pathlib import Path
import os,sys,json
from dataclasses import asdict
from gateway.approval.channel import pending_requests,record_decision
from gateway.approval.gate import APPROVE
queue=Path(sys.argv[1])
if sys.argv[2]=="--stdin":
    print("ready",flush=True)
    request_id=input()
else:
    request_id=sys.argv[2]
req,=[r for r in pending_requests(queue) if r.request_id==request_id]
if req.context is None or req.recompute_hash()!=req.call_hash:raise ValueError("invalid request")
decision=record_decision(queue,req,APPROVE,os.environ["AEGIS_APPROVAL_KEY"].encode())
print(json.dumps(asdict(decision)))
