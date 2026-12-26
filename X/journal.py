"""Single-host durable task journal. An event and its checkpoint precede dispatch."""

import copy
import fcntl
import hmac
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from gateway.approval.gate import verification_key, verify_proof
from gateway.core.canonical import canonical_json
from gateway.core.limits import (
    MAX_SNAPSHOT,
    Clock,
    Closed,
    hex_id,
    parse,
    read,
    require,
)
from gateway.core.state import derive, initial, project, tag, transition


def atomic(path, data):
    fd, raw = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(raw, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(raw).unlink(missing_ok=True)


class AuditFault(Exception):
    """The durable audit barrier was not reached."""


class Journal:
    def __init__(self, base, task, key):
        self.task = task
        require(isinstance(task, str) and re.fullmatch("[a-zA-Z0-9-]{1,64}", task))
        self.base = base
        self.key = derive(key, "journal")
        self.binding = derive(key, "local-binding")
        self.approval = os.getenv("AEGIS_APPROVAL_KEY", "").encode()
        require(not self.approval or self.approval != key, "key.reused")
        self.public = verification_key(self.approval) if self.approval else None
        self.clock = Clock()
        self.locked = False
        self.log = base / "audit" / (task + ".jsonl")
        self.anchor = base / "anchors" / task
        self.lock = base / "anchors" / (task + ".lock")

    def mac(self, data):
        return tag(self.binding, data)

    def _reset(self):
        self.seq, self.head, self.at = 0, "", 0
        self._state, self.rules, self.used = initial(), None, set()
        self.state = dict(self._state)

    def create(self):
        for p in (self.log.parent, self.anchor.parent):
            p.mkdir(exist_ok=True)
        with self.lock.open("xb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            require(not self.log.exists() and not self.anchor.exists(), "task.exists")
            atomic(self.log, b"")
            self._reset()
            self._commit("created", {}, None)

    @contextmanager
    def transaction(self):
        with self.lock.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Closed("task.busy")
            self.read()
            self.deadline = None
            self.locked = True
            try:
                yield self
            finally:
                self.locked = False

    def _reduce(self, event, details, at):
        if not self.seq:
            require(event == "created" and details == {})
            return initial(), None
        require(event != "activated" and at >= self.at)
        if event == "pending":
            require(details["request_id"] not in self.used, "approval.replayed")
        if event == "operator.reconciled":
            require(
                not self._state["activation"] and details["confirmed_head"] == self.head
            )
        return transition(self._state, self.rules, event, details, at)

    def _advance(self, row, sig, rules):
        self.seq, self.head, self.at = row["seq"], sig, row["at"]
        self._state, self.rules = row["state"], rules
        self.state = copy.deepcopy(self._state)
        if row["event"] == "pending":
            self.used.add(row["details"]["request_id"])

    def read(self):
        self._reset()
        try:
            with self.log.open("rb") as stream:
                while line := stream.readline(MAX_SNAPSHOT + 1):
                    row = parse(line, MAX_SNAPSHOT)
                    sig = row.pop("mac")
                    require(
                        set(row)
                        == {"task", "seq", "prev", "at", "event", "state", "details"}
                        and row["task"] == self.task
                        and type(row["seq"]) is int
                        and row["seq"] == self.seq + 1
                        and row["prev"] == self.head
                        and hex_id(sig)
                        and hmac.compare_digest(tag(self.key, row), sig)
                        and canonical_json(dict(row, mac=sig)) + b"\n" == line
                    )
                    state, rules = self._reduce(row["event"], row["details"], row["at"])
                    require(canonical_json(state) == canonical_json(row["state"]))
                    self._advance(row, sig, rules)
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            Closed,
        ) as exc:
            raise Closed("audit.integrity") from exc
        try:
            with self.anchor.open("rb") as anchor:
                require(
                    self.seq and anchor.read(65) == self.head.encode(),
                    "audit.checkpoint",
                )
        except OSError as exc:
            raise Closed("audit.checkpoint") from exc
        self.clock.now(self.at)

    def append(self, event, *, proof=None, **details):
        require(self.locked, "audit.unlocked")
        if event == "reviewed":
            review = self.state["review"]
            snapshot = read(self.base / ("approved-" + self.task + ".json"))
            details = dict(review=review, rules=project(snapshot, review))
        try:
            # Reauthenticate after a potentially long approval or backend wait.
            expected = self.seq, self.head
            self.read()
            require(expected == (self.seq, self.head), "audit.changed")
            if event == "pending":
                self.deadline = time.monotonic() + min(
                    details["expires_at"] - details["created_at"],
                    details["expires_at"] - self.clock.now() / 1e9,
                )
            if event == "dispatch" and self._state["approval"]:
                require(
                    self.deadline is not None and time.monotonic() < self.deadline,
                    "approval.expired",
                )
            self._commit(event, details, proof)
        except OSError as exc:
            raise AuditFault from exc

    def _commit(self, event, details, proof):
        at = self.clock.now(self.at)
        state, rules = self._reduce(event, details, at)
        if event == "dispatch":
            verify_proof(
                self.public, self.task, self._state, self.rules, details, proof
            )
        row = dict(
            task=self.task,
            seq=self.seq + 1,
            prev=self.head,
            at=at,
            event=event,
            state=state,
            details=details,
        )
        sig = tag(self.key, row)
        data = canonical_json(dict(row, mac=sig)) + b"\n"
        require(len(data) <= MAX_SNAPSHOT)
        fd = os.open(self.log, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        atomic(self.anchor, sig.encode())
        self._advance(row, sig, rules)
