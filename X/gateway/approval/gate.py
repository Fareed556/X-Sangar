"""Approval requests, grants, and the gate that verifies them.

The channel is only a transport. Whatever it returns, the gate accepts a
grant only if it is authentic, names this request, is bound to the hash of the
call about to be forwarded, has not expired and has not been used. A buggy or
compromised channel can therefore deny service but cannot authorise anything.
"""

from __future__ import annotations

import asyncio
import hmac
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from gateway.core.canonical import call_hash, canonical_json
from gateway.core.limits import MAX_TTL, hex_id, number, require
from gateway.core.state import derive, tag

APPROVE = "approve"
DENY = "deny"
MIN_KEY_BYTES = 32


@dataclass(frozen=True)
class ApprovalRequest:
    request_id: str
    session_id: str
    server: str
    tool: str
    arguments: Mapping[str, Any]
    definition_hash: str
    call_hash: str
    reasons: tuple[str, ...]
    created_at: float
    expires_at: float

    context: dict | None = None

    def to_document(self) -> dict[str, Any]:
        document = asdict(self)
        document["reasons"] = list(self.reasons)
        document["arguments"] = dict(self.arguments)
        return document

    @staticmethod
    def from_document(document: Mapping[str, Any]) -> ApprovalRequest:
        require(
            type(document) is dict
            and set(document) == set(ApprovalRequest.__annotations__)
        )
        require(
            hex_id(document["request_id"], 32)
            and type(document["arguments"]) is dict
            and type(document["reasons"]) is list
            and all(type(x) is str for x in document["reasons"])
            and all(
                type(document[k]) is str
                for k in (
                    "session_id",
                    "server",
                    "tool",
                    "definition_hash",
                    "call_hash",
                )
            )
            and number(document["created_at"])
            and number(document["expires_at"])
            and 0 < document["expires_at"] - document["created_at"] <= MAX_TTL
        )
        return ApprovalRequest(**dict(document, reasons=tuple(document["reasons"])))

    def recompute_hash(self) -> str:
        """Hash of the call as displayed. The operator tooling checks this
        against ``call_hash`` so that what is shown is what gets signed."""
        return call_hash(
            self.session_id,
            self.server,
            self.tool,
            self.arguments,
            self.definition_hash,
        )


@dataclass(frozen=True)
class Grant:
    request_id: str
    call_hash: str
    decision: str
    expires_at: float
    mac: str
    signature: str
    reviewer: dict | None = None


def commitment(key, call):
    return tag(derive(key, "approval-binding"), call)


def _mac(key, request, decision):
    return tag(
        derive(key, "approval-signature"),
        [
            request.session_id,
            request.server,
            request.tool,
            request.definition_hash,
            request.request_id,
            request.call_hash,
            decision,
            request.expires_at,
        ],
    )


def _signer(key):
    return Ed25519PrivateKey.from_private_bytes(derive(key, "approval-attestation"))


def verification_key(key):
    return _signer(key).public_key().public_bytes_raw()


def attestation(task, name, definition, request_id, expires_at, bound, decision):
    return canonical_json(
        [
            "X-Aegis/approval/2.0.1",
            task,
            name,
            definition,
            request_id,
            expires_at,
            bound,
            decision,
        ]
    )


def verify_proof(public, task, state, rules, details, proof):
    """The ledger needs neither the signing key nor cleartext arguments."""
    if details["grant"] is None:
        require(proof is None)
        return
    p = state["approval"]
    require(p and public and hex_id(proof, 128), "approval.invalid")
    msg = attestation(
        task,
        p["tool"],
        rules["tools"][p["tool"]]["definition"],
        p["request_id"],
        p["expires_at"],
        p["commitment"],
        APPROVE,
    )
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(proof), msg)
    except InvalidSignature:
        require(False, "approval.bad_signature")


def sign_decision(key: bytes, request: ApprovalRequest, decision: str) -> Grant:
    """Used by the operator side. Refuses to sign a request whose displayed
    fields do not hash to its ``call_hash``."""
    if decision not in (APPROVE, DENY):
        raise ValueError(f"decision must be {APPROVE!r} or {DENY!r}")
    if request.recompute_hash() != request.call_hash:
        raise ValueError("request fields do not match its call hash; refusing to sign")
    from gateway.proxy.naming import expose

    msg = attestation(
        request.session_id,
        expose(request.server, request.tool),
        request.definition_hash,
        request.request_id,
        request.expires_at,
        commitment(key, request.call_hash),
        decision,
    )
    return Grant(
        signature=_signer(key).sign(msg).hex(),
        request_id=request.request_id,
        call_hash=request.call_hash,
        decision=decision,
        expires_at=request.expires_at,
        mac=_mac(key, request, decision),
    )


class ApprovalChannel(Protocol):
    async def submit(self, request: ApprovalRequest) -> Grant | None:
        """Deliver ``request`` to the operator and wait for a decision.

        Returns ``None`` if no decision arrives before the request expires.
        Raises if the channel cannot be used at all."""
        ...


@dataclass(frozen=True)
class Outcome:
    granted: bool
    reason: str
    request_id: str = ""
    grant: Grant | None = None


class ApprovalGate:
    def __init__(
        self,
        channel: ApprovalChannel | None,
        key: bytes | None,
        *,
        ttl_seconds: float = 120.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._channel = channel
        self._key = key if key and len(key) >= MIN_KEY_BYTES else None
        require(number(ttl_seconds) and 0 < ttl_seconds <= MAX_TTL, "approval.ttl")
        self._ttl = ttl_seconds
        self._clock = clock
        self._consumed: set[str] = set()

    async def authorise(
        self,
        *,
        session_id: str,
        server: str,
        tool: str,
        arguments: Mapping[str, Any],
        definition_hash: str,
        reasons: tuple[str, ...],
        execution_hash: Callable[[], str],
        reserve=None,
        context=None,
    ) -> Outcome:
        """Ask the operator about one call.

        ``execution_hash`` is called after the decision arrives and must return
        the hash of the payload that is about to be forwarded. The grant is
        honoured only if it is bound to exactly that hash."""
        if self._channel is None or self._key is None:
            return Outcome(False, "approval.channel_unavailable")
        start = time.monotonic()
        now = self._clock()
        require(number(now), "clock.unsafe")
        request = ApprovalRequest(
            request_id=uuid.uuid4().hex,
            session_id=session_id,
            server=server,
            tool=tool,
            arguments=arguments,
            definition_hash=definition_hash,
            call_hash=call_hash(session_id, server, tool, arguments, definition_hash),
            reasons=reasons,
            created_at=now,
            context=context,
            expires_at=now + self._ttl,
        )
        if reserve is not None:
            await reserve(request)
        try:
            async with asyncio.timeout_at(
                asyncio.get_running_loop().time()
                + max(0, self._ttl - (time.monotonic() - start))
            ):
                grant = await self._channel.submit(request)
        except TimeoutError:
            return Outcome(False, "approval.timeout", request.request_id)
        except Exception:
            return Outcome(False, "approval.channel_unavailable", request.request_id)
        if grant is None:
            return Outcome(False, "approval.timeout", request.request_id)
        if time.monotonic() - start >= self._ttl:
            return Outcome(False, "approval.expired", request.request_id)
        ok, reason = self._verify(request, grant, execution_hash)
        return Outcome(ok, reason, request.request_id, grant if ok else None)

    def _verify(
        self, request: ApprovalRequest, grant: Grant, execution_hash: Callable[[], str]
    ) -> tuple[bool, str]:
        if self._key is None or not isinstance(grant, Grant) or not hex_id(grant.mac):
            return False, "approval.bad_signature"
        if (
            grant.request_id != request.request_id
            or grant.expires_at != request.expires_at
        ):
            return False, "approval.wrong_request"
        if grant.call_hash != request.call_hash or grant.call_hash != execution_hash():
            return False, "approval.hash_mismatch"
        if not hmac.compare_digest(_mac(self._key, request, grant.decision), grant.mac):
            return False, "approval.bad_signature"
        if grant.decision != APPROVE:
            return False, "approval.denied_by_operator"
        now = self._clock()
        if not number(now) or now < request.created_at or now >= grant.expires_at:
            return False, "approval.expired"
        if grant.request_id in self._consumed:
            return False, "approval.replayed"
        self._consumed.add(grant.request_id)
        return True, "approval.granted"
