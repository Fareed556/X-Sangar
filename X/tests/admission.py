"""Hold real approval gates open to measure the gateway's independent preauthorization queue."""
import asyncio,time,sys,os
from contextlib import AsyncExitStack
import cluster as lab
import activation as lab_ar
from gateway.approval.channel import pending_requests
from gateway.core.activation import token
from gateway.core.identity import post

async def lane(t,delay,expect_success):
    queue=lab.ROOT/"g1/queue"/t
    import aiohttp
    async with lab.session("client") as custom,aiohttp.ClientSession(connector=custom.connector,connector_owner=False,timeout=aiohttp.ClientTimeout(total=100)) as session:
        first=asyncio.create_task(lab_ar.call("g1",t,lab.mail,t,session))
        async with asyncio.timeout(12):
            while not (requests:=pending_requests(queue)):await asyncio.sleep(.03)
        if sys.argv[2]=="current" and t=="flow":
            # Disconnect a real mTLS client while its read is queued behind approval.
            abandoned=await lab_ar.origin("g1",t,lab.pub,{})
            try:
                async with asyncio.timeout(1):
                    await lab_ar.send("g1",t,lab.pub,{},abandoned,session)
            except TimeoutError:
                print("client disconnected behind active approval",flush=True)
            else:
                raise AssertionError("contender escaped serialized task")
        ident=await lab_ar.origin("g1",t,lab.pub,{})
        start=time.monotonic()
        async def contender():
            value=await lab_ar.send("g1",t,lab.pub,{},ident)
            return value,time.monotonic()-start
        contender_task=asyncio.create_task(contender())
        await asyncio.sleep(delay)
        proc=await asyncio.create_subprocess_exec(sys.executable,lab.APP/"tests/review_once.py",queue,requests[0].request_id,
            cwd=lab.ROOT/"reviewer",env=dict(os.environ,AEGIS_APPROVAL_KEY=lab_ar.approval,PYTHONPATH=str(lab.APP)),stdout=-1)
        await proc.communicate()
        assert proc.returncode==0
        assert await first=="Received"
        value,elapsed=await contender_task
        state=(await lab.admin(t,"verify"))["state"]
        print(t,delay,value,round(elapsed,3),"charged",state["total_calls"],flush=True)
        assert value==("Open Monday" if expect_success else "HTTP503")
        assert state["total_calls"]==1+int(expect_success) and not state["pending"]
        assert state["approval_requests"]==1 and lab.receipts().count(t)==1
        if not expect_success:
            assert await lab_ar.call("g1",t,lab.pub)=="Open Monday"

async def main():
    lab_ar.mode="queue"
    async with AsyncExitStack() as stack:
        clock=asyncio.create_task(lab_ar.renew())
        try:
            await lab_ar.bootstrap(stack)
            trials=[lane("flow",22,sys.argv[2]=="current"),lane("guard",41,False)]
            if sys.argv[2]=="current":
                async def unrelated():
                    async with asyncio.timeout(12):
                        while not all(pending_requests(lab.ROOT/"g1/queue"/t) for t in ("flow","guard","review")):
                            await asyncio.sleep(.05)
                        assert await lab_ar.call("g1","fence",lab.pub)=="Open Monday"
                        print("three approvals pending, unrelated activation completed",flush=True)
                trials.extend([lane("review",16,True),unrelated()])
            await asyncio.gather(*trials)
        finally:clock.cancel()
if __name__=="__main__":
    if not __debug__:raise RuntimeError("assertions required")
    try:asyncio.run(main())
    finally:
        for n in list(lab.children):lab.stop(n)
