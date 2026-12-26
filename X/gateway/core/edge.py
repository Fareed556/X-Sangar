"""Gateway side of P0–P7. Require direct registry answers in addition to task acknowledgments."""

import asyncio
import time
from gateway.core.activation import exact, equals, bind_args, token
from gateway.core.identity import evidence
from gateway.core.canonical import digest
from gateway.core.limits import require, BACKEND
from gateway.receiver.activation import result_data


class Call:
    def __init__(self, router, origin, server, tool, args):
        self.router = router
        self.node = n = router.node
        self.online = router.online
        self.target = router.clients[server]
        exact(origin, "identity salt")
        self.identity = origin["identity"]
        self.op = self.identity["payload"]["operation_id"]
        self.salt = origin["salt"]
        self.args = args
        self.i = i = evidence(n, {"identity": self.identity}, self.op)
        equals(i, gateway_id=n.name, task=router.task, server=server, tool=tool)
        bind_args(i, self.salt, args)
        spec = n.allowed(i)["tools"][tool]
        for field, values in spec.get("resources", {}).items():
            require(
                field in args and any(digest(args[field]) == digest(v) for v in values),
                "ar.resource",
            )
        self.context = dict(origin=origin, generation=router.j.state["generation"])

    async def run(self, name, binding, grant, proof, reviewer, fresh, doc):
        n, r, i, op = self.node, self.router, self.i, self.op
        started = time.monotonic()
        prepared = await r.record(
            "ar.intent",
            operation_id=op,
            tool=name,
            binding=binding,
            grant=grant,
            signature=proof,
            reviewer=reviewer,
        )
        evidence(n, prepared, op)
        require(prepared["identity"] == self.identity)
        p = prepared["intent"]["payload"]
        equals(
            p,
            review_digest=r.j.state["review"],
            review_generation=r.j.state["generation"],
        )
        req = n.sign(
            "request",
            i["receiver_id"],
            op,
            p["expires_ms"],
            gateway_id=n.name,
            receiver_id=i["receiver_id"],
            task=r.task,
            call_commitment=i["call_commitment"],
            identity_digest=digest(self.identity),
            intent_digest=digest(prepared["intent"]),
            nonce=token(),
        )
        b, _ = await self.online.ask("attempt", op, "REQUESTED", request=req)
        require(b["request"] == req)
        # No retries on dispatch, consumption or backend calls.
        receipt = await self.target.issue(req)
        evidence(n, dict(b, receipt=receipt), op)
        verified, _ = await self.online.ask("verified", op, "ISSUED")
        require(verified == dict(b, receipt=receipt))
        await r.record(
            "ar.verified",
            operation_id=op,
            receipt_digest=digest(receipt),
            request_digest=digest(req),
        )
        await r.checked(i["server"], doc)
        r.live()
        fresh()
        armed = await r.record(
            "dispatch", tool=name, binding=binding, grant=grant, proof=proof
        )
        checked, _ = await self.online.ask("check", op, "ARMED")
        require(
            armed == checked
            and checked["receipt"] == receipt
            and checked["request"] == req
        )
        fresh()
        require(
            time.monotonic() - started < 15
            and n.now() + 500 < receipt["payload"]["expires_ms"]
        )
        async with asyncio.timeout(BACKEND):
            result = await self.target.dispatch(
                i["tool"],
                self.args,
                dict(
                    operation_id=op,
                    receipt_id=receipt["payload"]["receipt_id"],
                    dispatch_digest=digest(armed["dispatch"]),
                    salt=self.salt,
                ),
            )
        fingerprint = digest(result_data(result))
        await r.record(
            "result",
            tool=name,
            binding=binding,
            failed=bool(result.is_error),
            result_digest=fingerprint,
        )
        completed, _ = await self.online.ask("release", op, "COMPLETE")
        equals(completed["outcome"]["payload"], result_digest=fingerprint)
        return result
