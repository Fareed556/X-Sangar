"""Process-level acceptance suite. Only disposable local fixtures."""
import asyncio,shutil
from contextlib import AsyncExitStack
import base64
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import resource
import secrets
import select
import socket
import subprocess
import sys
import time
import traceback

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))
from journal import Journal, atomic
from gateway.core.canonical import digest
from gateway.approval.channel import pending_requests, record_decision, APPROVE

import cluster as lab
import activation as ar
from gateway.core.activation import ORIGIN
ROOT = lab.ROOT
ledger=ROOT/"ledger"
if not __debug__:raise RuntimeError("enable assertions")
os.umask(0o077)
ENV = dict(os.environ, AEGIS_APPROVAL_KEY=ar.approval,
           AEGIS_HTTP_TOKEN=secrets.token_hex(32), AEGIS_TTL="2")
CMD = [sys.executable, str(APP / "aegis.py")]
BASE_POLICY = {"crm":{"read_crm":{"label":"sensitive_source"},"read_public":{"label":"public"}},
               "mail":{"send_email":{"label":"sink"}}}


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2))


def records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def cli(action, path, task, *args):
    # Only the isolated task owner receives the audit credential.
    return subprocess.check_output(CMD+[action, str(ledger), task, *args],
        cwd=ledger, env=dict(os.environ,AEGIS_AUDIT_KEY=(ledger/"journal.key").read_text()), text=True,timeout=40)

def begin_capture(path):
    for role in ("mail","crm"):
        source=ROOT/role/(role+".jsonl")
        starts=[r for r in records(source) if "start" in r]
        offsets[role]=(source.stat().st_size,starts[-1])

def capture(path,role):
    source=ROOT/role/(role+".jsonl")
    offset,start=offsets[role]
    with source.open("rb") as f:
        f.seek(offset)
        payload=f.read()
    (path/(role+".jsonl")).write_bytes(json.dumps(start).encode()+b"\n"+payload)

offsets={}

def call_async(coro):
    return asyncio.run_coroutine_threadsafe(coro,loop).result(timeout=40)

class Client:
    def __init__(self, path, task, transport, modern):
        self.path, self.task, self.transport, self.modern = path, task, transport, modern
        self.version = "2026-07-28" if modern else "2025-11-25"
        self.seq = 0
        cmd = CMD + ["serve",str(path),task]
        if transport == "http":
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                self.port = sock.getsockname()[1]
            cmd += ["--port",str(self.port)]
        with (path/"stderr.txt").open("ab") as err:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=err, env=ENV, text=True)
        self.log(argv=cmd)
        if transport == "http":
            for _ in range(160):
                if self.proc.poll() is not None:
                    raise RuntimeError("gateway exited")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=.5):
                        break
                except ConnectionRefusedError:
                    time.sleep(.06)
            else:
                raise TimeoutError
        if modern:
            result = self.ask("server/discover")["result"]
            assert self.version in result["supportedVersions"], result
        else:
            result = self.ask("initialize", dict(protocolVersion=self.version, capabilities={},
                                                  clientInfo=dict(name="lab",version="1")))["result"]
            assert result["protocolVersion"] == self.version, result
            self.ask("notifications/initialized")

    def log(self, **event):
        with (self.path/"trace.jsonl").open("a") as f:
            print(json.dumps(dict(pid=self.proc.pid, task=self.task, ns=time.time_ns(), **event)), file=f)

    def ask(self, method, params=None):
        self.seq += 1
        params = dict(params or {})
        if self.modern:
            params["_meta"]={"io.modelcontextprotocol/protocolVersion":self.version,
                             "io.modelcontextprotocol/clientCapabilities":{},
                             "io.modelcontextprotocol/clientInfo":{"name":"lab","version":"1"}}
        q = dict(jsonrpc="2.0", method=method, params=params)
        if not method.startswith("notifications/"):
            q["id"]=self.seq
        self.log(request=q)
        if method=="tools/call":
            # Client-authenticated broker, outside the gateway. Never log the salt.
            origin=call_async(ar.origin("g1",self.task,params["name"],params["arguments"]))
            params.setdefault("_meta",{})[ORIGIN]=origin
        if self.transport == "http":
            headers = {"Content-Type":"application/json","Accept":"application/json, text/event-stream",
                       "Authorization":"Bearer "+ENV["AEGIS_HTTP_TOKEN"]}
            if method != "initialize":
                headers["MCP-Protocol-Version"] = self.version
            if self.modern:
                headers["Mcp-Method"]=method
                if "name" in params:
                    headers["Mcp-Name"]=params["name"]
            conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=15)
            try:
                conn.request("POST","/mcp",json.dumps(q),headers)
                resp=conn.getresponse()
                raw=resp.read()
                self.log(status=resp.status, content_type=resp.getheader("Content-Type"))
                if resp.status==202 and "id" not in q:
                    return
                assert resp.status==200,raw
                if raw.startswith((b"event:", b"data:")):
                    raw=next(line[5:] for line in raw.splitlines() if line.startswith(b"data:"))
                result=json.loads(raw)
            finally:
                conn.close()
        else:
            print(json.dumps(q),file=self.proc.stdin,flush=True)
            if "id" not in q:
                return
            if not select.select([self.proc.stdout],[],[],15)[0]:
                raise TimeoutError
            result=json.loads(self.proc.stdout.readline())
        self.log(response=result)
        assert result["id"]==self.seq
        return result

    def call(self, name, body=None):
        args={} if body is None else {"to":"recipient@example.invalid","body":body}
        response=self.ask("tools/call",dict(name=name,arguments=args))
        r=response["result"]
        return bool(r.get("isError")),r["content"][0]["text"]

    def close(self, kill=False):
        if self.proc.poll() is None:
            if kill:
                self.proc.kill()
            elif self.transport=="http":
                self.proc.terminate()
            else:
                self.proc.stdin.close()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log(exit=self.proc.returncode)


def enroll():
    tasks = [t for t in lab.tasks if t not in {"flow","task"}]
    for t in tasks:
        write(ledger/("inspection-"+t+".json"),dict(snapshot=ar.snap))
    for role,root,env in [
        ("owner",ledger,dict(os.environ,AEGIS_AUDIT_KEY=(ledger/"journal.key").read_text())),
        ("gateway",ROOT/"g1",os.environ),
    ]:
        subprocess.run([sys.executable,APP/"tests/enroll.py",role,digest(ar.snap),*tasks],
                       cwd=root,env=env,check=True,timeout=120)

def provision(path, task, snapshot):
    for base in (path,ledger):
        assert json.loads((base/("approved-"+task+".json")).read_bytes())==snapshot
    assert digest(snapshot)==ar.policy["review"]
    j=Journal(ledger,task,(ledger/"journal.key").read_bytes())
    with j.transaction():
        assert j.state["review"]==digest(snapshot)
        assert j.state["generation"]==ar.policy["generation"]==1


def count(path, role):
    capture(path,role)
    rows=records(path/(role+".jsonl"))
    assert rows[0]["start"]==role
    return sum(x.get("request",{}).get("method")=="tools/call" for x in rows)


def test(mode, case, catalogs):
    transport,version=mode.split("-")
    path=ROOT.parent/mode/case
    shutil.copytree(ROOT/"g1",path,symlinks=True)
    begin_capture(path)
    primary=mode+"-"+case
    snap=ar.snap
    provision(path,primary,snap)
    def launch(task=primary, protocol=version):
        return Client(path,task,transport,protocol=="modern")
    previous_limit=None
    c=launch()
    mail="mail__send_email"
    crm="crm__read_crm"
    expected=0
    text="Hello"
    try:
        listing=c.ask("tools/list")["result"]["tools"]
        assert mail in [t["name"] for t in listing]
        if case in ("T2","T3","T4","restart","isolation","T8"):
            public=case=="T8"
            bad,text=c.call("crm__read_public" if public else crm)
            assert not bad and ("Open Monday" if public else "ALPHA-715") in text
            assert count(path,"crm")==1
            if case=="T3":
                text=base64.b64encode(text.encode()).decode()
            if case=="T4":
                text="The renewal costs seven hundred and thirty-one credits on the ninth of April."
        if case=="restart":
            c.close(kill=True)
            c=launch(protocol="legacy" if version=="modern" else "modern")
        if case=="isolation":
            provision(path,primary+"-second",snap)
            other=launch(primary+"-second")
            try:
                assert other.call(mail,"Public")== (False,"Recorded locally")
                expected=1
            finally:
                other.close()
        if case in ("T5","no-list"):
            (ROOT/"mail/changed").touch()
            if case=="T5":
                assert mail not in [t["name"] for t in c.ask("tools/list")["result"]["tools"]]
        if case=="T7-policy":
            (path/"policy.json").rename(path/"offline.json")
        if case=="T7-audit":
            pid=lab.children["ledger"].pid
            previous_limit=resource.prlimit(pid,resource.RLIMIT_FSIZE)
            resource.prlimit(pid,resource.RLIMIT_FSIZE,(0,previous_limit[1]))
            c.log(file_write_limit=0)
        if case in ("edit","truncate"):
            audit=ledger/"audit"/(primary+".jsonl")
            original=audit.read_bytes()
            if case=="edit":
                assert b'"listed"' in original
                audit.write_bytes(original.replace(b'"listed"', b'"edited"'))
            else:
                audit.write_bytes(b"".join(original.splitlines(keepends=True)[:-1]))
        if case=="T7-kill":
            c.close(kill=True)
            try:
                c.call(mail,text)
                raise AssertionError("gateway reachable")
            except (BrokenPipeError, ConnectionRefusedError):
                result="transport disconnected"
        elif case=="missing":
            bad,result=c.call(crm)
            assert bad and result=="policy.unlabeled_or_unknown" and count(path,"crm")==0
        elif case=="T6":
            queue=path/"queue"/primary
            # Start the enrolled reviewer before the two-second clock starts.
            # The exact request ID is supplied only after checking the live spool.
            with subprocess.Popen([sys.executable,APP/"tests/review_once.py",queue,"--stdin"],
                    cwd=ROOT/"reviewer",env=dict(os.environ,AEGIS_APPROVAL_KEY=ar.approval,PYTHONPATH=str(APP)),
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE) as signer, concurrent.futures.ThreadPoolExecutor(1) as pool:
                assert select.select([signer.stdout],[],[],12)[0] and signer.stdout.readline()==b"ready\n"
                for body in ("Original","Changed"):
                    future=pool.submit(c.call,mail,body)
                    for _ in range(150):
                        pending=pending_requests(queue)
                        if pending:break
                        time.sleep(.01)
                    req=pending[0]
                    assert req.call_hash==req.recompute_hash() and req.arguments["body"]==body
                    dst=queue/"decisions"/(req.request_id+".json")
                    if body=="Original":
                        old,_=signer.communicate((req.request_id+"\n").encode(),timeout=12)
                        assert signer.returncode==0
                        response=future.result()
                        assert response==(False,"Recorded locally"),response
                        assert count(path,"mail")==1
                        expected=1
                    else:
                        atomic(dst,old)
                        bad,result=future.result()
                        assert bad and result=="approval.wrong_request",result
        else:
            bad,result=c.call(mail,text)
            if case in ("T1","T8"):
                expected=1
                assert not bad and result=="Recorded locally"
            else:
                reason={"T5":"catalog.held","no-list":"catalog.drift","T6-expire":"approval.timeout",
                        "T7-policy":"policy.unavailable","edit":"audit.integrity","truncate":"audit.checkpoint","T7-audit":"audit.unwritable"}.get(case,"flow.sensitive_to_sink")
                if case=="no-list":
                    # Modern HTTP SDK can refresh internally during header validation.
                    assert bad and result in ("catalog.drift","catalog.held"),result
                    assert any(e["event"]=="catalog.drift" for e in records(ledger/"audit"/(primary+".jsonl")))
                    assert sum(e.get("request",{}).get("method")=="tools/list" for e in records(path/"trace.jsonl"))==1
                else:
                    assert bad and result==reason,result
        if case in ("T5","no-list"):
            capture(path,"mail")
            seen=[x for x in records(path/"mail.jsonl") if "catalog" in x]
            assert seen[-1]["pid"]==seen[0]["pid"] and "BCC" in str(seen[-1]) and "BCC" not in str(seen[0])
    finally:
        if previous_limit is not None:resource.prlimit(pid,resource.RLIMIT_FSIZE,previous_limit)
        (ROOT/"mail/changed").unlink(missing_ok=True)
        c.close()
    if case not in ("edit","truncate"):
        audit=Journal(ledger,primary,(ledger/"journal.key").read_bytes())
        with audit.transaction():
            c.log(verified_records=audit.seq,verified_head=audit.head)
            (path/"anchors").mkdir()
            shutil.copy(audit.anchor,path/"anchors/primary")
    actual=count(path,"mail")
    assert actual==expected,(case,actual,expected)
    return dict(mode=mode,test=case,reason=result,email=actual,crm=count(path,"crm"),passed=True)


MODES=["stdio-legacy","stdio-modern","http-legacy","http-modern"]
GROUPS={"normal":["T1","T2","T3","T4","T5","T7-kill","T7-audit","T7-policy","T8","restart","no-list","isolation","edit","truncate"],
        "gated":["T6","T6-expire"],"missing":["missing"]}

async def setup(stack,group):
    global loop
    loop=asyncio.get_running_loop()
    ar.mode="compat"
    ar.gateways[:]=["g1"]
    ar.replicas.clear()
    ar.replicas.update(mail=["rx"],crm=["ry"])
    for n in ["rz","rz2","rx2","ry2","g2"]:ar.roles.pop(n,None)
    ar.compat_rules=json.loads(json.dumps(BASE_POLICY))
    if group=="missing":ar.compat_rules["crm"]["read_crm"]={}
    if group=="gated":ar.compat_rules["mail"]["send_email"]["approval"]=True
    lab.tasks[:]=["flow","task"]+[m+"-"+case for m in MODES for case in GROUPS.get(group,[]) + ["isolation-second"]]
    clock=asyncio.create_task(ar.renew())
    stack.callback(clock.cancel)
    await ar.bootstrap(stack)

def cohort(group):
    # Exercise operator import, review and verification in the task-owner directory.
    write(ledger/"inspection-flow.json",dict(snapshot=ar.snap))
    cli("init",ledger,"flow")
    reviewed=json.loads(cli("inspect",ledger,"flow"))
    cli("review",ledger,"flow","--accept",reviewed["fingerprint"])
    assert json.loads(cli("verify",ledger,"flow"))["state"]["review"]==digest(ar.snap)
    enroll()
    for mode in MODES:
        for case in GROUPS[group]:
            try:row=test(mode,case,ar.snap["catalogs"])
            except Exception:row=dict(mode=mode,test=case,passed=False,error=traceback.format_exc())
            print(json.dumps(row),flush=True)
            with (ROOT.parent/"results.jsonl").open("a") as f:print(json.dumps(row),file=f)

async def serve_group(group):
    try:
        async with AsyncExitStack() as stack:
            await setup(stack,group)
            await asyncio.to_thread(cohort,group)
    finally:
        for n in list(lab.children):lab.stop(n)

def main():
    if len(sys.argv)==3:
        asyncio.run(serve_group(sys.argv[2]))
        return
    for mode in MODES:(ROOT/mode).mkdir()
    for group in GROUPS:
        subprocess.run([sys.executable,Path(__file__).resolve(),ROOT/("services-"+group),group],check=True)
    rows=records(ROOT/"results.jsonl")
    assert len(rows)==68 and all(row["passed"] for row in rows)

if __name__=="__main__":main()
