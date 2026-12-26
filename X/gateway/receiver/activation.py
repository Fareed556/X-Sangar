"""Receiver-side policy, issue, consume and single-use STARTING guard."""

import asyncio, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from gateway.core.activation import bind_args, equals, exact, token, signed_bytes
from gateway.core.canonical import digest
from gateway.core.limits import require, hex_id, Catalog, CATALOG, BACKEND
from aegis import validate_arguments


def result_data(result):
    return result.model_dump(mode="json", by_alias=True, exclude_none=True)


class Receiver:
    def __init__(self, node, online, executor):
        self.node, self.online, self.executor = node, online, executor
        self.server = node.cfg["server"]
        self.target = node.policy["targets"][self.server]
        require(
            node.name in self.target["replicas"]
            and digest(node.cfg["backend"]) == self.target["deployment_digest"]
        )
        self.lock = asyncio.Lock()
        self.verified_files = None

    async def list_tools(self):
        if self.node.cfg["backend"]["kind"] == "stdio":
            from gateway.receiver.executor import validate_command
            from pathlib import Path

            spec = self.node.cfg["backend"]
            stamp = tuple(Path(p).stat().st_ctime_ns for p in spec["files"])
            if stamp != self.verified_files:
                validate_command(spec)
                self.verified_files = stamp
        async with asyncio.timeout(CATALOG):
            tools = await self.executor.list_tools()
        cat = Catalog()
        for tool in tools:
            cat.add(tool)
        return list(cat.items.values())

    async def scope(self, b, peer):
        i = b["identity"]["payload"]
        p = b["intent"]["payload"]
        equals(
            i,
            server=self.server,
            gateway_id=peer,
            receiver_id=self.target["receiver_id"],
        )
        spec = self.target["tools"][i["tool"]]
        require(
            [i["principal_id"], i["task"], peer, i["tool"]] in self.node.cfg["allow"],
            "ar.receiver_policy",
        )
        require(not spec["approval"] or p["approval_required"])
        tools = {
            x.name: x.model_dump(mode="json", by_alias=True, exclude_unset=True)
            for x in await self.list_tools()
        }
        require(digest(tools) == self.target["catalog_digest"], "catalog.drift")
        definition = tools[i["tool"]]
        require(digest([p["review_digest"], definition]) == p["definition_digest"])
        return i, definition

    async def issue(self, peer, request):
        n = self.node
        op = request["payload"]["operation_id"]
        n.verify(request, "request", self.target["receiver_id"], op, peer)
        b, d = await self.online.ask("inspect", op, "REQUESTED", available=("ISSUED",))
        require(b["request"] == request)
        i, _ = await self.scope(b, peer)
        if "receipt" in b:
            return b["receipt"]
        receipt = n.sign(
            "receipt",
            peer,
            op,
            request["payload"]["expires_ms"],
            receiver_id=i["receiver_id"],
            replica_id=n.name,
            gateway_id=peer,
            task=i["task"],
            request_digest=digest(request),
            intent_digest=digest(b["intent"]),
            nonce=request["payload"]["nonce"],
            receipt_id=token(),
            decision="allow",
            scope_revision=n.policy["revision"],
            review_generation=n.policy["generation"],
            issue_decision_id=d["decision_id"],
        )
        answer, _ = await self.online.ask("issue", op, "ISSUED", receipt=receipt)
        require(answer["receipt"] == receipt)
        return receipt

    async def invoke(self, peer, name, args, meta):
        exact(meta, "operation_id receipt_id dispatch_digest salt")
        op = meta["operation_id"]
        require(hex_id(op))
        async with self.lock:
            n = self.node
            b, _ = await self.online.ask("check", op, "ARMED")
            i, tool = await self.scope(b, peer)
            equals(i, tool=name)
            bind_args(i, meta["salt"], args)
            validate_arguments(tool["inputSchema"], args)
            spec = self.target["tools"][name]
            for field, values in spec.get("resources", {}).items():
                require(
                    field in args
                    and any(digest(args[field]) == digest(value) for value in values),
                    "ar.resource",
                )
            equals(
                meta,
                dispatch_digest=digest(b["dispatch"]),
                receipt_id=b["receipt"]["payload"]["receipt_id"],
            )
            deadline = (
                time.monotonic()
                + (b["dispatch"]["payload"]["expires_ms"] - n.now() - 500) / 1000
            )
            async with self.online.http.ws_connect(
                self.online.url + "/v2/worker", compress=0, max_msg_size=131072
            ) as ws:
                channel = await asyncio.wait_for(ws.receive_str(), 2)
                require(hex_id(channel))
                worker = Ed25519PrivateKey.generate()
                public = worker.public_key().public_bytes_raw().hex()
                nonce = token()
                chk, spent = await self.online.ask(
                    "consume",
                    op,
                    "CONSUMED",
                    ws=ws,
                    challenge=digest([public, nonce, channel]),
                    public=public,
                    nonce=nonce,
                    receipt_digest=digest(b["receipt"]),
                )
                require(b == chk and time.monotonic() < deadline)
                challenge = token()
                proof = worker.sign(
                    signed_bytes("worker", [digest(spent), op, challenge])
                ).hex()
                chk, start = await self.online.ask(
                    "start", op, "STARTING", ws=ws, challenge=challenge, proof=proof
                )
                del worker
                require(b == chk and time.monotonic() < deadline)
                require(n.now() + 500 < start["expires_ms"])
                # The only backend execution site. No retries, including after a lost response.
                async with asyncio.timeout(BACKEND):
                    result = await self.executor.invoke_once(name, args, op)
            outcome = n.sign(
                "outcome",
                n.trust["task"],
                op,
                n.now() + 15000,
                receiver_id=i["receiver_id"],
                replica_id=n.name,
                task=i["task"],
                receipt_digest=digest(b["receipt"]),
                dispatch_digest=digest(b["dispatch"]),
                consume_decision_id=spent["decision_id"],
                start_decision_id=start["decision_id"],
                backend_operation_id=op,
                status="error" if result.is_error else "success",
                result_digest=digest(result_data(result)),
                effect_reference_digest=None,
            )
            response, _ = await self.online.ask(
                "finish", op, "OUTCOME", outcome=outcome
            )
            require(response["outcome"] == outcome)
            return result
