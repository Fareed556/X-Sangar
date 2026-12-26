"""Installed CLI and independent owner re-review through signed lab epochs."""
import asyncio,concurrent.futures,http.client,json,os,subprocess,sys,time
from contextlib import AsyncExitStack
import run as lab
from gateway.core.canonical import digest
from gateway.core.activation import govern
from gateway.core.limits import read
ar=lab.ar
services=lab.lab
lab.CMD[:]=[sys.argv[2]]
lab.ENV.pop("PYTHONPATH",None)
root=lab.ROOT/"g1"
results=[]

def check(name,condition):
    if not condition:raise AssertionError(name)
    results.append(name)
    print(name,flush=True)
    lab.write(lab.ROOT/"checks.json",results)

async def republish(generation):
    # Only between calls. Stop all signers, retain the history, witness, journal,
    # spent IDs and counters, then advance the signed manifest and policy.
    for name in ["auth","ledger","rx","ry","broker"]:services.stop(name)
    for r in ("rx","ry"):
        (lab.ROOT/r/"control.sock").unlink(missing_ok=True)
    prev=digest(read(lab.ROOT/"auth/trust.json"))
    ar.snap["policy"]=read(root/"policy.json")
    review=digest(ar.snap)
    p=ar.policy
    p.update(epoch=generation,revision=generation,generation=generation,review=review)
    for s,target in p["targets"].items():
        for name,entry in target["tools"].items():
            entry["definition"]=digest([review,ar.snap["catalogs"][s][name]])
            entry["approval"]=ar.snap["policy"][s][name].get("approval",False)
    install=dict(p["installs"]["g1"]["payload"],review_generation=generation,epoch=generation,review_digest=review,artifact_digest=review)
    p["installs"]["g1"]=govern(ar.install,"install",install)
    policy=govern(ar.policy_key,"policy",p)
    ar.trust.update(version=generation,epoch=generation,previous=prev,policy_digest=digest(policy))
    manifest=govern(ar.root,"manifest",ar.trust)
    for actor in ar.roles:
        ar.write(lab.ROOT/actor/"policy.signed",policy)
        ar.write(lab.ROOT/actor/"trust.json",manifest)
    await ar.start("auth","ledger","rx","ry","broker")

def approve_catalog(generation):
    if generation>1:lab.call_async(republish(generation))
    inspected=json.loads(services.cli("g1","inspect","task"))
    assert inspected["snapshot"]==ar.snap
    ar.write(lab.ledger/"inspection-task.json",inspected)
    snap=json.loads(lab.cli("inspect",root,"task"))
    lab.cli("review",root,"task","--accept",snap["fingerprint"])
    services.cli("g1","install","task","--accept",snap["fingerprint"])

def launch(transport="stdio"):
    return lab.Client(root,"task",transport,transport=="http")

def exercise():
    lab.begin_capture(root)
    lab.cli("init",root,"task")
    approve_catalog(1)
    mail="mail__send_email"
    c=launch()
    try:
        c.ask("tools/list")
        (lab.ROOT/"mail/changed").touch()
        check("drift held",c.call(mail,"first")== (True,"catalog.drift") and lab.count(root,"mail")==0)
    finally:
        c.close()
    (lab.ROOT/"mail/changed").unlink()
    c=launch()
    try:
        check("hold persisted after restart and reversion",c.call(mail,"second")== (True,"catalog.held") and lab.count(root,"mail")==0)
    finally:
        c.close()
    approve_catalog(2)
    c=launch()
    try:
        check("explicit review restored access",c.call(mail,"clean")== (False,"Recorded locally") and lab.count(root,"mail")==1)
    finally:
        c.close()
    policy=read(root/"policy.json")
    policy["mail"]["send_email"]["approval"]=True
    lab.write(root/"policy.json",policy)
    approve_catalog(3)
    lab.ENV["AEGIS_TTL"]="10"
    c=launch()
    try:
        c.ask("tools/list")
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            result=pool.submit(c.call,mail,"approved fixture")
            for _ in range(300):
                if list((root/"queue/task/pending").glob("*.json")):
                    break
                time.sleep(.01)
            operator=subprocess.run(lab.CMD+["answer",str(root),"task"],input="APPROVE\n",text=True,
                                    capture_output=True,cwd=lab.ROOT/"reviewer",env=lab.ENV,timeout=8,check=True)
            assert "approved fixture" in operator.stdout
            check("operator CLI signed exact fixture",result.result()==(False,"Recorded locally") and lab.count(root,"mail")==2)
        check("legacy CRM read", "ALPHA" in c.call("crm__read_crm")[1])
        other=launch("http")
        try:
            other.ask("server/discover")
            check("same task across simultaneous processes and transports",
                  other.call(mail,"private")== (True,"flow.sensitive_to_sink") and lab.count(root,"mail")==2)
            conn=http.client.HTTPConnection("127.0.0.1",other.port,timeout=3)
            conn.request("POST","/mcp",b"{}")
            check("unauthenticated HTTP rejected",conn.getresponse().status==403)
            conn.close()
        finally:
            other.close()
    finally:
        c.close()
    verified=json.loads(lab.cli("verify",root,"task"))
    lab.write(lab.ROOT/"verified.json",verified)
    check("audit verified after review and restart",verified["state"]["sensitive"] and verified["records"]>10)

    assert verified["state"]["generation"]==3 and verified["state"]["total_calls"]==3 and verified["state"]["approval_requests"]==1

async def main():
    try:
        async with AsyncExitStack() as stack:
            await lab.setup(stack,"extra")
            await asyncio.to_thread(exercise)
    finally:
        for n in list(services.children):services.stop(n)
if __name__=="__main__":asyncio.run(main())
