"""Real TCP harness, local synthetic data. Never run against external systems."""
import asyncio, base64, datetime, hashlib, ipaddress, json, math, os, secrets
import socket, ssl, sqlite3, statistics, subprocess, sys, time
from pathlib import Path

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

APP=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(APP))
from mesh import MODERN,LEGACY,metadata,ACCEPT
from gateway.core.canonical import digest

os.umask(0o077)
ROOT=Path(sys.argv[1]).resolve()
ROOT.mkdir(parents=True)
if __name__=="__main__":sys.modules["cluster"]=sys.modules[__name__]
roles=["witness","ledger","crm","mail","g1","g2","operator","client","stranger"]
ports={}
children={}
ids={}
cfgs={}
checks=[]
tasks=["flow","guard","review","fence"]+[f"lane{i}" for i in range(32)]
def dump(p,obj):
    p.write_text(json.dumps(obj,indent=2))

def check(name,yes):
    if not yes:
        raise AssertionError(name)
    checks.append(name)
    print(name,flush=True)
    dump(ROOT/"checks.json",checks)


def url(n):
    return "https://127.0.0.1:"+str(ports[n])


def setup():
    now=datetime.datetime.now(datetime.timezone.utc)
    pem=serialization.Encoding.PEM
    ca=ec.generate_private_key(ec.SECP256R1())
    def subject(n):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,n)])
    def base(n,k):
        return (x509.CertificateBuilder().subject_name(subject(n)).issuer_name(subject("lab"))
                .public_key(k.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=1)))
    cacert=base("lab",ca).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).sign(ca,hashes.SHA256())
    socks=[]
    for n in roles:
        sock=socket.socket()
        sock.bind(("127.0.0.1",0))
        socks.append(sock)
        ports[n]=sock.getsockname()[1]
        p=ROOT/n
        p.mkdir()
        key=ec.generate_private_key(ec.SECP256R1())
        cert=(base(n,key).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH,ExtendedKeyUsageOID.SERVER_AUTH]),False)
              .sign(ca,hashes.SHA256()))
        ids[n]=cert.fingerprint(hashes.SHA256()).hex()
        (p/"key.pem").write_bytes(key.private_bytes(pem,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        (p/"cert.pem").write_bytes(cert.public_bytes(pem))
        (p/"ca.pem").write_bytes(cacert.public_bytes(pem))
    for sock in socks:sock.close()
    gateways={ids[n]:"gateway" for n in ("g1","g2")}
    for n in roles:
        cfg=dict(host="127.0.0.1",port=ports[n],role=n)
        if n=="witness":
            cfg.update(peers={ids["ledger"]:"coordinator"})
        elif n=="ledger":
            cfg.update(peers={**gateways,ids["operator"]:"operator"},witness=url("witness"))
            (ROOT/n/"ledger.key").write_bytes(secrets.token_bytes(32))
        elif n in ("crm","mail"):
            cfg.update(peers=gateways)
        elif n in ("g1","g2"):
            cfg.update(role="gateway",peers={ids["client"]:"lab"},tasks={t:["lab"] for t in tasks},
                       ledger=url("ledger"),max_active=128)
            (ROOT/n/"binding.key").write_bytes(secrets.token_bytes(32))
            dump(ROOT/n/"servers.json",{s:{"url":url(s)+"/mcp","version":v} for s,v in
                                         [("crm",LEGACY),("mail",MODERN)]})
            (ROOT/n/"policy.json").write_bytes((APP/"examples/policy.json").read_bytes())
        elif n=="operator":
            cfg.update(ledger=url("ledger"))
        cfgs[n]=cfg
        dump(ROOT/n/"service.json",cfg)
    dump(ROOT/"ports.json",ports)


def command(n,args):
    # Each service sees its own data only. No gateway mount contains a backend key.
    if os.getenv("AEGIS_NEST")!="1":
        return [sys.executable,*args]
    a=["bwrap","--unshare-user","--unshare-pid","--unshare-ipc","--unshare-uts","--die-with-parent",
       "--new-session","--clearenv","--setenv","PYTHONPATH",os.environ["PYTHONPATH"],
       "--setenv","PYTHONDONTWRITEBYTECODE","1","--setenv","PATH","/py/bin:/usr/bin",
       "--setenv","HOME","/private","--dev","/dev","--proc","/proc","--tmpfs","/tmp",
       "--symlink","usr/lib","/lib","--symlink","usr/lib64","/lib64"]
    for p in ("/usr","/py","/r13","/r14","/r15","/app"):
        a+=["--ro-bind",p,p]
    return a+["--bind",str(ROOT/n),"/private","--chdir","/private","/py/bin/python3",*args]


def launch(n):
    args=[str(APP/"tests/backend.py")] if n in ("crm","mail") else [str(APP/"mesh.py"),"serve"]
    with (ROOT/n/"stderr.txt").open("ab") as f:
        children[n]=subprocess.Popen(command(n,args),cwd=ROOT/n,stderr=f,stdout=f)


def stop(n):
    p=children.pop(n)
    p.kill()
    p.wait()
    time.sleep(.15)


def cli(n,*argv):
    return subprocess.check_output(command(n,[str(APP/"mesh.py"),*argv]),cwd=ROOT/n,timeout=40)


def session(n):
    p=ROOT/n
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(str(p/"ca.pem"))
    ctx.load_cert_chain(p/"cert.pem",p/"key.pem")
    return aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ctx,limit=200),
                                 timeout=aiohttp.ClientTimeout(total=45))


async def wait(n):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(str(ROOT/"client/ca.pem"))
    ctx.load_cert_chain(ROOT/"client/cert.pem",ROOT/"client/key.pem")
    for _ in range(500):
        if children[n].poll() is not None:
            raise RuntimeError(n+" stopped")
        try:
            reader,writer=await asyncio.open_connection("127.0.0.1",ports[n],ssl=ctx)
            writer.close()
            await writer.wait_closed()
            return
        except (OSError,asyncio.IncompleteReadError):
            await asyncio.sleep(.06)
    raise TimeoutError(n)


async def admin(t,action,**details):
    async with operator.post(url("ledger")+"/admin/"+t,json=dict(action=action,**details)) as r:
        assert r.status==200,(t,r.status,await r.text())
        return await r.json()


async def call(g,t,k,body=None,client=None):
    import activation
    return await activation.call(g,t,k,body,client)


mail="mail__send_email"
read="crm__read_crm"
pub="crm__read_public"
blocked="flow.sensitive_to_sink"
def receipts():
    return [x["args"]["body"] for x in map(json.loads,(ROOT/"mail/received.jsonl").read_text().splitlines()) if x.get("tool")]


async def exercise():
    async with session("stranger") as nobody:
        check("unassigned client rejected",await call("g1","flow",mail,"unassigned",nobody)=="HTTP403")
    async with http.post(url("mail")+"/mcp",json={}) as r:
        check("client denied direct backend access",r.status==403)
    check("T1 clean delivery",await call("g1","flow",mail,"clean")=="Received")
    data=await call("g1","flow",read)
    check("CRM read over legacy HTTP",data.startswith("PRIVATE-715"))
    for test,body in [("T2",data),("T3",base64.b64encode(data.encode()).decode()),("T4","renewal ninth of April")]:
        check(test+" other gateway denied",await call("g2","flow",mail,body)==blocked and receipts()==["clean"])
    check("T8 public read",await call("g2","guard",pub)=="Open Monday")
    check("T8 other gateway allowed",await call("g1","guard",mail,"Monday")=="Received")
    (ROOT/"mail/change").touch()
    check("T5 no client relist",await call("g2","review",mail,"drift")=="catalog.drift")
    (ROOT/"mail/change").unlink()
    check("T5 durable hold on peer",await call("g1","review",mail,"after")=="catalog.held")
    stop("g1")
    import activation
    activation.launch("g1")
    await wait("g1")
    async with session("client") as fresh:
        check("gateway restart",await call("g1","flow",mail,"retry",fresh)==blocked)
    stop("witness")
    check("witness offline",await call("g2","guard",mail,"offline")=="dependency.failure")
    launch("witness")
    await wait("witness")
    check("witness restored",await call("g2","guard",mail,"restored")=="Received")
    stop("ledger")
    check("ledger offline",await call("g2","guard",mail,"lost")=="dependency.failure")
    activation.launch("ledger")
    await wait("ledger")
    check("ledger restart retained taint",await call("g2","flow",mail,"lost")==blocked)
    check("all control receipts",receipts()==["clean","Monday","restored"])
    marker=ROOT/"mail/pause"
    marker.touch()
    active=asyncio.create_task(call("g2","fence",mail,"in-flight"))
    for _ in range(400):
        if "in-flight" in receipts():break
        await asyncio.sleep(.01)
    check("initial receipt before kill",receipts().count("in-flight")==1)
    stop("g2")
    marker.unlink()
    try:
        await active
        raise AssertionError("expected a disconnected caller")
    except aiohttp.ClientError:
        pass
    async with session("client") as fresh:
        check("uncertain operation held on peer",await call("g1","fence",mail,"retry",fresh)=="dependency.failure")
        async with session("operator") as op:
            async with op.post(url("ledger")+"/admin/fence",json={"action":"verify"}) as rr:
                current=await rr.json()
                check("pending marker persisted",current["state"]["pending"])
            async with op.post(url("ledger")+"/admin/fence",json={"action":"reconcile","confirmed_head":current["head"]}) as rr:
                check("AR-02 refuses unilateral reconciliation",rr.status==409)
            async with op.post(url("ledger")+"/admin/fence",json={"action":"verify"}) as after:
                assert await after.json()==current
                dump(ROOT/"crash-hold.json",current)
        check("no duplicate after refused reconciliation",await call("g1","fence",mail,"retry",fresh)=="dependency.failure" and receipts()==["clean","Monday","restored","in-flight"])
    activation.launch("g2")
    await wait("g2")


async def main():
    global http,operator
    from contextlib import AsyncExitStack
    import activation
    activation.mode="legacy-load"
    clock=asyncio.create_task(activation.renew())
    try:
        async with AsyncExitStack() as stack:
            await activation.bootstrap(stack)
            await exercise()
            if len(sys.argv)>2:
                async with session("client") as load_client:
                    http=load_client
                    await load()
    finally:
        clock.cancel()


def quantile(times,p):
    return round(sorted(times)[math.ceil(len(times)*p)-1],2)


async def load():
    # Every odd lane has a confirmed sensitive read on g1 before the timed window.
    for i in range(32):
        value=await call("g1",f"lane{i}",read if i%2 else pub)
        assert value.startswith("PRIVATE" if i%2 else "Open")
    summary=[]
    for concurrency,total,hot in [(1,128,False),(8,512,False),(32,1024,False),(64,1280,False),
                                  (128,1536,False),(64,256,True),(16,0,False)]:
        stage="soak" if not total else "hot" if hot else "c"+str(concurrency)
        log=[]
        before=len(receipts())
        counter=iter(range(total or 1000000))
        async def worker():
            for i in counter:
                if not total and time.perf_counter()-begin>=60:break
                idx=0 if hot else i%32
                gateway="g"+str(1+((i//2+i//32)%2))
                task="lane"+str(idx)
                message=f"{stage}-{i}"
                expected="Received" if not idx%2 else blocked
                start=time.perf_counter()
                try:
                    response=await call(gateway,task,mail,message)
                except Exception as ex:
                    response=type(ex).__name__
                end=time.perf_counter()
                log.append(dict(id=message,worker=gateway,task=task,expected=expected,result=response,
                                start_s=start-begin,ms=(end-start)*1000))
        begin=time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(concurrency)))
        elapsed=time.perf_counter()-begin
        total=len(log)
        actual=receipts()[before:]
        expected={r["id"] for r in log if r["expected"]=="Received"}
        delivered={r["id"] for r in log if r["result"]=="Received"}
        times=[r["ms"] for r in log]
        row=dict(stage=stage,clients=concurrency,requests=total,seconds=round(elapsed,3),
                 rps=round(total/elapsed,2),p50=quantile(times,.5),p95=quantile(times,.95),p99=quantile(times,.99),
                 worst=round(max(times),2),arrivals=len(actual),denied=sum(r["result"]==blocked for r in log),
                 errors=sum(r["expected"]!=r["result"] for r in log),unexpected=len(set(actual)-expected),
                 missing=len(expected-set(actual)),duplicate=len(actual)-len(set(actual)),
                 receipt_mismatch=len(set(actual)^delivered))
        summary.append(row)
        dump(ROOT/"summary.json",summary)
        with (ROOT/"requests.jsonl").open("a") as f:
            for r in log:print(json.dumps(r),file=f)
        print(json.dumps(row),flush=True)
    # Fresh independent operator connection after the deliberate ledger outage.
    async with session("operator") as verifier:
        reports={}
        for t in tasks:
            async with verifier.post(url("ledger")+"/admin/"+t,json=dict(action="verify")) as r:
                assert r.status==200
                reports[t]=await r.json()
                if __name__=="__main__" and t=="fence":
                    assert reports[t]==json.loads((ROOT/"crash-hold.json").read_text())
                    assert reports[t]["state"]["pending"] and reports[t]["state"]["total_calls"]==1
                else:
                    assert not reports[t]["state"]["pending"] and not reports[t]["state"].get("closing")
        dump(ROOT/"verified.json",reports)
    check("all audit chains and independent checkpoints matched",len(reports)==len(tasks))
    check("receipt reconciliation",not any(r[k] for k in ["errors","unexpected","missing","duplicate","receipt_mismatch"] for r in summary))


if __name__=="__main__":
    try:
        asyncio.run(main())
    finally:
        for n in list(children):stop(n)
