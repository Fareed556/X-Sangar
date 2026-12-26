"""Drive real protocol endpoints as an enrolled test gateway. No test server or policy overrides."""

import asyncio, time
from contextlib import AsyncExitStack
from cluster import ROOT, check, url
from gateway.core.activation import Node, token, equals
from gateway.core.identity import session, Online, evidence
from gateway.core.canonical import digest, canonical_json, call_hash
from gateway.core.limits import Closed, parse
from gateway.receiver.activation import result_data
from gateway.receiver.bridge import link
from gateway.approval.gate import ApprovalRequest, sign_decision, APPROVE, commitment
from gateway.core.state import derive, tag
from gateway.proxy.naming import expose


async def together(fn):
    barrier = asyncio.Barrier(32)

    async def go(index):
        await barrier.wait()
        try:
            return await fn(index)
        except Closed:
            return None

    return await asyncio.gather(*(go(i) for i in range(32)))


async def run(test, count):
    n = Node(ROOT / "g1")
    r = Node(ROOT / "reviewer")
    before = len(test.lab.receipts())
    key = derive((ROOT / "g1/binding.key").read_bytes(), "edge-binding")
    async with AsyncExitStack() as stack:
        auth = Online(n, await stack.enter_async_context(session(n, "auth")))
        client = await stack.enter_async_context(session(n, "ledger"))
        for server, tool in (
            ("mail", "send_email"),
            ("notes", "write"),
            ("crm", "read_public"),
        ):
            remotes = []
            for replica in test.replicas[server]:
                spec = dict(
                    test.servers[server], peer=replica, url=url(replica) + "/mcp"
                )
                if "socket" in spec:
                    spec["socket"] = str(ROOT / replica / "control.sock")
                remote = await stack.enter_async_context(link(n, spec))
                await remote.list_tools()
                remotes.append(remote)
            name = expose(server, tool)
            definition = n.policy["targets"][server]["tools"][tool]["definition"]
            completed = set()
            for j in range(count):
                task = "cut" + str(j // 9)
                args = (
                    dict(body="race" + str(j), to="sink@example.invalid")
                    if server == "mail"
                    else dict(value="note" + str(j))
                    if server == "notes"
                    else {}
                )
                origin = await test.origin(n.name, task, name, args)
                ident = origin["identity"]
                i = ident["payload"]
                op = i["operation_id"]
                async with client.ws_connect(
                    url("ledger") + "/tx/" + task, compress=0
                ) as ws:

                    async def exchange(doc):
                        await ws.send_str(canonical_json(doc).decode())
                        return parse(await ws.receive_str())

                    async def event(kind, proof=None, **details):
                        return (
                            await exchange(
                                dict(event=kind, proof=proof, details=details)
                            )
                        )["extra"]

                    state = parse(await ws.receive_str())["state"]
                    if not state["active"]:
                        await exchange(dict(snapshot=test.snap))
                    h = call_hash(task, server, tool, args, definition)
                    binding = tag(key, h)
                    grant = proof = reviewer = None
                    if server == "notes":
                        now = time.time()
                        grant = token()[:32]
                        req = ApprovalRequest(
                            request_id=grant,
                            session_id=task,
                            server=server,
                            tool=tool,
                            arguments=args,
                            definition_hash=definition,
                            call_hash=h,
                            created_at=now,
                            expires_at=now + 30,
                            reasons=("test",),
                        )
                        await event(
                            "pending",
                            tool=name,
                            binding=binding,
                            request_id=grant,
                            created_at=now,
                            expires_at=req.expires_at,
                            commitment=commitment(test.approval.encode(), h),
                        )
                        proof = sign_decision(
                            test.approval.encode(), req, APPROVE
                        ).signature
                        reviewer = r.sign(
                            "reviewer",
                            "auth",
                            op,
                            int(req.expires_at * 1000),
                            decision=APPROVE,
                            approval_request_id=grant,
                            existing_grant_digest=digest(proof),
                            identity_digest=digest(ident),
                            review_generation=1,
                            definition_digest=definition,
                            call_commitment=i["call_commitment"],
                        )
                    prepared = await event(
                        "ar.intent",
                        operation_id=op,
                        tool=name,
                        binding=binding,
                        grant=grant,
                        signature=proof,
                        reviewer=reviewer,
                    )
                    intent = prepared["intent"]
                    q = n.sign(
                        "request",
                        server,
                        op,
                        intent["payload"]["expires_ms"],
                        identity_digest=digest(ident),
                        intent_digest=digest(intent),
                        gateway_id="g1",
                        receiver_id=server,
                        task=task,
                        call_commitment=i["call_commitment"],
                        nonce=token(),
                    )
                    b, _ = await auth.ask("attempt", op, "REQUESTED", request=q)
                    answers = await together(lambda z: remotes[z % 2].issue(q))
                    valid = [v for v in answers if v]
                    assert valid and all(v == valid[0] for v in valid)
                    receipt = valid[0]
                    assert await remotes[1].issue(q) == receipt
                    evidence(n, dict(b, receipt=receipt), op)
                    verified, _ = await auth.ask("verified", op, "ISSUED")
                    assert verified["receipt"] == receipt
                    await event(
                        "ar.verified",
                        operation_id=op,
                        receipt_digest=digest(receipt),
                        request_digest=digest(q),
                    )
                    armed = await event(
                        "dispatch", proof=proof, tool=name, binding=binding, grant=grant
                    )
                    assert (await auth.ask("check", op, "ARMED"))[0] == armed
                    meta = dict(
                        operation_id=op,
                        receipt_id=receipt["payload"]["receipt_id"],
                        dispatch_digest=digest(armed["dispatch"]),
                        salt=origin["salt"],
                    )
                    if j == 0:
                        for bad_args, bad_meta in [
                            (dict(args, extra="bad"), meta),
                            (args, dict(meta, salt=token())),
                            (args, dict(meta, receipt_id=token())),
                            (args, dict(meta, dispatch_digest=token())),
                        ]:
                            try:
                                await remotes[1].dispatch(tool, bad_args, bad_meta)
                            except Closed:
                                continue
                            raise AssertionError("accepted modified dispatch")
                    results = await together(
                        lambda z: remotes[z % 2].dispatch(tool, args, meta)
                    )
                    winners = [v for v in results if v is not None]
                    assert len(winners) == 1 and not winners[0].is_error
                    fp = digest(result_data(winners[0]))
                    await event(
                        "result",
                        tool=name,
                        binding=binding,
                        failed=False,
                        result_digest=fp,
                    )
                    done, _ = await auth.ask("release", op, "COMPLETE")
                    equals(done["outcome"]["payload"], result_digest=fp)
                    await ws.send_json({"end": True})
                    for replay in [
                        remotes[0].issue(q),
                        remotes[1].dispatch(tool, args, meta),
                    ]:
                        try:
                            await replay
                        except Closed:
                            continue
                        raise AssertionError("replay")
                completed.add(op)
                if (j + 1) % 10 == 0:
                    print(server, j + 1, flush=True)
            check(
                f"{server} E2/E4 {count} x 32 synchronized issues and protected requests, two replicas, one result each",
                len(completed) == count,
            )
        check(
            "independent mail receipts",
            test.lab.receipts()[before:] == ["race" + str(i) for i in range(count)],
        )
        check(
            "independent notebook writes",
            test.notes() == ["note" + str(i) for i in range(count)],
        )
