"""Approval channels.

``FileChannel`` is the real out-of-band channel: the gateway writes a pending
request to a spool directory and an operator answers from another terminal
with ``x-aegis answer``. ``CallbackChannel`` runs an operator function
in process and is used by tests and by the evaluation harness.
"""

from __future__ import annotations

import asyncio
import fcntl
import os
import tempfile
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from gateway.approval.gate import APPROVE, DENY, ApprovalRequest, Grant, sign_decision
from gateway.core.canonical import canonical_json
from gateway.core.limits import MAX_SNAPSHOT, Closed, hex_id, number, read, require

POLL_SECONDS = 0.1
KEY_ENV = "MCPGW_APPROVAL_KEY"


def key_from_env(variable: str = KEY_ENV) -> bytes | None:
    """The approval key lives in the environment of the gateway and of the
    operator tool, never in a file that a filesystem tool could read."""
    value = os.environ.get(variable)
    return value.encode("utf-8") if value else None


class CallbackChannel:
    """An operator simulated by a function ``request -> approve?``."""

    def __init__(self, operator: Callable[[ApprovalRequest], bool], key: bytes) -> None:
        self._operator = operator
        self._key = key
        self.requests: list[ApprovalRequest] = []

    async def submit(self, request: ApprovalRequest) -> Grant | None:
        self.requests.append(request)
        return sign_decision(
            self._key, request, APPROVE if self._operator(request) else DENY
        )


class FileChannel:
    """Spool directory with ``pending/`` and ``decisions/`` sub-directories."""

    def __init__(
        self, directory: Path, *, clock: Callable[[], float] = time.time
    ) -> None:
        self.directory = directory
        self._clock = clock

    async def submit(self, request: ApprovalRequest) -> Grant | None:
        require(hex_id(request.request_id, 32))
        name = request.request_id + ".json"
        pending = self.directory / "pending" / name
        decision = self.directory / "decisions" / name
        with _locked(self.directory):
            _sweep(self.directory)
            require(not pending.exists() and not decision.exists())
            owner = _publish(pending, request.to_document())
        try:
            deadline = time.monotonic() + (request.expires_at - request.created_at)
            while (
                time.monotonic() < deadline
                and request.created_at <= self._clock() < request.expires_at
            ):
                if decision.exists():
                    return _read_grant(decision)
                await asyncio.sleep(POLL_SECONDS)
            return None
        finally:
            with owner, _locked(self.directory):
                _remove(pending)
                _remove(decision)


@contextmanager
def _locked(directory):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (directory / ".lock").open("a") as lock:
        # Bound contention with another reviewer or service.
        deadline = time.monotonic() + 0.25
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < deadline, "approval.busy")
                time.sleep(0.005)
        for name in ("pending", "decisions"):
            (directory / name).mkdir(exist_ok=True, mode=0o700)
        yield


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove(path):
    path.unlink(missing_ok=True)
    _sync(path.parent)


def _sweep(directory):
    # Published requests retain an inode lock until cancellation or process death.
    for folder in ("pending", "decisions"):
        for tmp in (directory / folder).glob("*.tmp"):
            _remove(tmp)
    for p in (directory / "pending").glob("*.json"):
        with p.open("rb") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            _remove(p)
    for p in (directory / "decisions").glob("*.json"):
        if not (directory / "pending" / p.name).exists():
            _remove(p)


def cleanup(directory):
    if directory.exists():
        with _locked(directory):
            _sweep(directory)


def _publish(path, document):
    data = canonical_json(document)
    require(len(data) <= MAX_SNAPSHOT)
    owner = tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False)
    try:
        fcntl.flock(owner, fcntl.LOCK_EX)
        owner.write(data)
        owner.flush()
        os.fsync(owner.fileno())
        os.link(owner.name, path)
        _sync(path.parent)
        return owner
    except BaseException:
        owner.close()
        raise
    finally:
        Path(owner.name).unlink(missing_ok=True)


def _read_grant(path):
    d = read(path, 4096)
    require(
        set(d) == set(Grant.__annotations__)
        and hex_id(d["request_id"], 32)
        and hex_id(d["call_hash"])
        and hex_id(d["mac"])
        and hex_id(d["signature"], 128)
        and number(d["expires_at"])
        and d["decision"] in (APPROVE, DENY)
    )
    return Grant(**d)


def pending_requests(directory: Path) -> list[ApprovalRequest]:
    found = []
    if directory.exists():
        with _locked(directory):
            _sweep(directory)
            for path in (directory / "pending").glob("*.json"):
                try:
                    req = ApprovalRequest.from_document(read(path))
                    if (
                        req.request_id == path.stem
                        and req.created_at <= time.time() < req.expires_at
                        and not (directory / "decisions" / path.name).exists()
                    ):
                        found.append(req)
                except (Closed, OSError, ValueError, KeyError, TypeError):
                    continue
    return sorted(found, key=lambda r: r.created_at)


def record_decision(
    directory: Path, request: ApprovalRequest, decision: str, key: bytes
) -> Grant:
    require(hex_id(request.request_id, 32))
    name = request.request_id + ".json"
    with _locked(directory):
        _sweep(directory)
        require(
            request.created_at <= time.time() < request.expires_at
            and canonical_json(read(directory / "pending" / name))
            == canonical_json(request.to_document())
        )
        grant = sign_decision(key, request, decision)
        if request.context is not None and decision == APPROVE:
            from dataclasses import replace
            from gateway.core.activation import Node, bind_args, equals
            from gateway.core.canonical import digest

            n = Node()
            origin = request.context["origin"]
            op = origin["identity"]["payload"]["operation_id"]
            i = n.verify(origin["identity"], "identity", n.trust["authority"], op)
            bind_args(i, origin["salt"], request.arguments)
            equals(i, task=request.session_id, server=request.server, tool=request.tool)
            require(n.policy["generation"] == request.context["generation"])
            require(
                n.allowed(i)["tools"][request.tool]["definition"]
                == request.definition_hash
            )
            signed = n.sign(
                "reviewer",
                n.trust["authority"],
                op,
                int(request.expires_at * 1000),
                decision=decision,
                approval_request_id=request.request_id,
                existing_grant_digest=digest(grant.signature),
                identity_digest=digest(origin["identity"]),
                review_generation=n.policy["generation"],
                definition_digest=request.definition_hash,
                call_commitment=i["call_commitment"],
            )
            grant = replace(grant, reviewer=signed)
        _publish(directory / "decisions" / name, asdict(grant)).close()
        return grant
