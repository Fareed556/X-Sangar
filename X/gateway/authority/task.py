"""Task-side independent checks. A transaction belongs to one authenticated gateway."""

from gateway.core.activation import exact, equals
from gateway.core.canonical import digest
from gateway.core.identity import hd
from gateway.core.limits import require
from gateway.core.state import transition
from gateway.proxy.naming import expose
from gateway.approval.gate import verify_proof


class Operation:
    def __init__(self, node, online, ledger, peer, t):
        self.node, self.online, self.ledger, self.peer, self.task = (
            node,
            online,
            ledger,
            peer,
            t,
        )
        self.phase = None

    async def event(self, last, event, d, proof):
        n, L, t = self.node, self.ledger, self.task
        state = last[2]["state"]
        if event in ("listed", "denied", "pending", "catalog.drift"):
            require(self.phase is None or event in ("denied", "catalog.drift"))
            if state["activation"]:
                await self.online.cancel(state["activation"], t)
            if self.phase is not None:
                self.phase = "blocked"
            return await L.commit(t, last, event, d, proof), None
        rules = L.rules[t]
        require(
            state["review"] == n.policy["review"]
            and state["generation"] == n.policy["generation"]
        )
        if event == "ar.intent":
            require(self.phase is None and proof is None)
            exact(d, "operation_id tool binding grant signature reviewer")
            self.op = op = d["operation_id"]
            b, _ = await self.online.ask("lookup", op, "REGISTERED")
            ident = b["identity"]
            i = ident["payload"]
            equals(i, task=t, gateway_id=self.peer)
            require(d["tool"] == expose(i["server"], i["tool"]))
            target = n.allowed(i)
            self.dispatch = {k: d[k] for k in ("tool", "binding", "grant")}
            self.signature = d["signature"]
            # Run every existing dispatch test now, then again at actual dispatch.
            transition(state, rules, "dispatch", self.dispatch, L.clock.now())
            verify_proof(L.public, t, state, rules, self.dispatch, self.signature)
            review = d["reviewer"]
            spec = rules["tools"][d["tool"]]
            need = state["approval"] is not None
            require(not target["tools"][i["tool"]]["approval"] or need)
            if need:
                p = n.verify(review, "reviewer", n.trust["authority"], op)
                equals(
                    p,
                    approval_request_id=d["grant"],
                    existing_grant_digest=digest(self.signature),
                    decision="approve",
                    identity_digest=digest(ident),
                    review_generation=state["generation"],
                    call_commitment=i["call_commitment"],
                    definition_digest=spec["definition"],
                )
            else:
                require(review is None)
            audit = dict(
                operation_id=op,
                identity_digest=digest(ident),
                tool=d["tool"],
                binding=d["binding"],
            )
            last = await L.commit(t, last, event, audit)
            until = min(n.now() + 15000, i["expires_ms"])
            if need:
                until = min(
                    until, p["expires_ms"], int(state["approval"]["expires_at"] * 1000)
                )
            intent = n.sign(
                "intent",
                n.trust["authority"],
                op,
                until,
                identity_digest=digest(ident),
                backend_id=target["backend_id"],
                deployment_digest=target["deployment_digest"],
                review_generation=state["generation"],
                review_digest=state["review"],
                definition_digest=spec["definition"],
                install_digest=n.installation(i),
                scope_revision=n.policy["revision"],
                approval_required=need,
                reviewer_digest=hd(review),
                task_seq=last[0],
                task_head=last[1],
                checkpoint_digest=digest([t, last[0], last[1]]),
                **{
                    k: i[k]
                    for k in (
                        "principal_id",
                        "task",
                        "gateway_id",
                        "receiver_id",
                        "server",
                        "tool",
                        "action",
                        "call_commitment",
                    )
                },
            )
            b, _ = await self.online.ask(
                "prepare", op, "PREPARED", intent=intent, reviewer=review
            )
            require(b["intent"] == intent)
            self.intent = intent
            self.phase = "prepared"
            return last, b
        if event == "ar.verified":
            require(self.phase == "prepared" and proof is None)
            exact(d, "operation_id receipt_digest request_digest")
            b, _ = await self.online.ask("verified", self.op, "ISSUED")
            require(b["intent"] == self.intent)
            equals(
                d,
                operation_id=self.op,
                receipt_digest=digest(b["receipt"]),
                request_digest=digest(b["request"]),
            )
            self.evidence = b
            self.phase = "verified"
            return await L.commit(t, last, event, d), None
        if event == "dispatch":
            require(
                self.phase == "verified"
                and d == self.dispatch
                and proof == self.signature
            )
            b, _ = await self.online.ask("verified", self.op, "ISSUED")
            require(b == self.evidence)
            last = await L.commit(t, last, event, d, proof)
            p = self.intent["payload"]
            dispatch = n.sign(
                "dispatch",
                p["receiver_id"],
                self.op,
                b["receipt"]["payload"]["expires_ms"],
                task=t,
                gateway_id=self.peer,
                receiver_id=p["receiver_id"],
                intent_digest=digest(self.intent),
                request_digest=digest(b["request"]),
                receipt_digest=digest(b["receipt"]),
                task_seq=last[0],
                task_head=last[1],
                checkpoint_digest=digest([t, last[0], last[1]]),
                approval_spend_digest=p["reviewer_digest"],
            )
            b, _ = await self.online.ask("arm", self.op, "ARMED", dispatch=dispatch)
            require(b["dispatch"] == dispatch)
            self.phase = "armed"
            return last, b
        require(event == "result" and self.phase == "armed" and proof is None)
        exact(d, "tool binding failed result_digest")
        b, _ = await self.online.ask("result", self.op, "OUTCOME")
        o = b["outcome"]["payload"]
        equals(
            o,
            result_digest=d["result_digest"],
            status="error" if d["failed"] else "success",
        )
        last = await L.commit(
            t,
            last,
            event,
            dict(tool=d["tool"], binding=d["binding"], failed=d["failed"]),
        )
        await self.online.ask(
            "complete",
            self.op,
            "COMPLETE",
            sealed_head=last[1],
            outcome_digest=digest(b["outcome"]),
        )
        last = await L.commit(t, last, "ar.closed", dict(operation_id=self.op))
        self.phase = "done"
        return last, None
