"""AR-02 v2. Strict wire types and role-pinned Ed25519 evidence."""

import re
import secrets
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from gateway.core.canonical import canonical_json, digest
from gateway.core.limits import Closed, Clock, hex_id, integer, require, read, parse

BODY_LIMIT = 16384
COMMON = "v kind alg kid issuer audience environment tenant epoch operation_id issued_ms expires_ms"
KINDS = {
    "identity": (
        "broker",
        "client_request_id principal_id task gateway_id receiver_id server tool action call_commitment authentication_event_id",
    ),
    "reviewer": (
        "reviewer",
        "decision approval_request_id existing_grant_digest identity_digest review_generation definition_digest call_commitment",
    ),
    "intent": (
        "task",
        "identity_digest principal_id task gateway_id receiver_id backend_id deployment_digest server tool action call_commitment review_generation review_digest definition_digest install_digest scope_revision approval_required reviewer_digest task_seq task_head checkpoint_digest",
    ),
    "request": (
        "gateway",
        "identity_digest intent_digest gateway_id receiver_id task call_commitment nonce",
    ),
    "receipt": (
        "receiver",
        "receiver_id replica_id gateway_id task request_digest intent_digest nonce receipt_id decision scope_revision review_generation issue_decision_id",
    ),
    "dispatch": (
        "task",
        "task gateway_id receiver_id intent_digest request_digest receipt_digest task_seq task_head checkpoint_digest approval_spend_digest",
    ),
    "decision": (
        "authority",
        "phase decision reason_code challenge requester_id decision_id intent_digest request_digest receipt_digest dispatch_digest scope_revision review_generation registry_seq commit_seq checkpoint_digest",
    ),
    "outcome": (
        "outcome",
        "receiver_id replica_id task receipt_digest dispatch_digest consume_decision_id start_decision_id backend_operation_id status result_digest effect_reference_digest",
    ),
}
NUM = set(
    "v epoch issued_ms expires_ms review_generation scope_revision task_seq registry_seq commit_seq".split()
)
BINARY = set(
    "operation_id client_request_id authentication_event_id call_commitment nonce receipt_id issue_decision_id task_head decision_id challenge consume_decision_id start_decision_id backend_operation_id".split()
)
NULL = {
    "intent": {"reviewer_digest"},
    "dispatch": {"approval_spend_digest"},
    "decision": {"receipt_digest", "dispatch_digest"},
    "outcome": {"result_digest", "effect_reference_digest"},
}
ESC = "io.x-aegis/ar02"
ORIGIN = "io.x-aegis/identity"


def token():
    return secrets.token_hex(32)


def exact(d, keys):
    require(type(d) is dict and set(d) == set(keys.split()), "ar.fields")
    return d


def wire(raw, limit=BODY_LIMIT):
    d = parse(raw, limit)
    require(canonical_json(d) == raw, "ar.canonical")
    return d


def signed_bytes(kind, p):
    return b"X-Aegis/AR-02/v2/" + kind.encode("ascii") + b"\0" + canonical_json(p)


def verify_raw(pub, signature, data):
    require(hex_id(pub) and hex_id(signature, 128), "ar.key")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
            bytes.fromhex(signature), data
        )
    except InvalidSignature as exc:
        raise Closed("ar.signature") from exc


def types(p, kind):
    role, fields = KINDS[kind]
    exact(p, COMMON + " " + fields)
    require(p["v"] == 2 and p["kind"] == kind and p["alg"] == "Ed25519", "ar.header")
    for k, v in p.items():
        if v is None and k in NULL.get(kind, ()):
            continue
        if k in NUM:
            ok = integer(v)
        elif k.endswith("_digest") or k in BINARY:
            ok = hex_id(v)
        elif k == "approval_request_id":
            ok = hex_id(v, 32)
        elif k == "approval_required":
            ok = type(v) is bool
        else:
            ok = type(v) is str and re.fullmatch("[a-zA-Z0-9_.-]{1,128}", v)
        require(ok, "ar.type")
    require(len(canonical_json(p)) <= BODY_LIMIT - 160, "ar.size")
    ttl = {
        "decision": 2000,
        "request": 15000,
        "receipt": 15000,
        "dispatch": 15000,
        "intent": 15000,
    }.get(kind, 360000)
    require(0 < p["expires_ms"] - p["issued_ms"] <= ttl, "ar.ttl")
    return role


def commitment(salt, tenant, task, server, tool, args):
    require(hex_id(salt) and type(args) is dict, "ar.commitment")
    return digest(["AR-02/call/v2", salt, tenant, task, server, tool, "call", args, {}])


def equals(p, **kw):
    require(
        all(
            k in p and canonical_json(p[k]) == canonical_json(v) for k, v in kw.items()
        ),
        "ar.binding",
    )


def bind_args(p, salt, args):
    equals(
        p,
        action="call",
        call_commitment=commitment(
            salt, p["tenant"], p["task"], p["server"], p["tool"], args
        ),
    )


def govern(key, kind, doc):
    return {"payload": doc, "signature": key.sign(signed_bytes(kind, doc)).hex()}


def verified(pub, kind, d):
    exact(d, "payload signature")
    verify_raw(pub, d["signature"], signed_bytes(kind, d["payload"]))
    return d["payload"]


def private(path):
    require(
        not path.is_symlink() and path.is_file() and not path.stat().st_mode & 0o077,
        "ar.secret",
    )
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


class TimeGuard:
    """Read two signed, boot-relative synchronization observations from enrolled samplers."""

    def __init__(self, root, pubs):
        require(len(pubs) == 2 and len(set(pubs)) == 2)
        self.clock = Clock()
        self.path = root / "time.json"
        self.pubs = pubs
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.cache = None
        self.high = 0

    def now(self, floor=0):
        ns = self.clock.now()
        data = self.path.read_bytes()
        if data != self.cache:
            docs = wire(data)
            samples = []
            for pub, d in zip(self.pubs, docs, strict=True):
                p = verified(pub, "time", d)
                exact(p, "boot mono_ms utc_ms error_ms")
                require(
                    p["boot"] == self.boot
                    and integer(p["mono_ms"])
                    and integer(p["utc_ms"])
                    and integer(p["error_ms"], 0, 250),
                    "ar.sync",
                )
                samples.append(p)
            self.samples = samples
            self.cache = data
        now = ns // 1000000
        mono = time.monotonic_ns() // 1000000
        require(now >= max(self.high, floor), "ar.rollback")
        for s in self.samples:
            age = mono - s["mono_ms"]
            require(
                0 <= age < 60000
                and abs(s["utc_ms"] + age - now) + s["error_ms"] <= 250,
                "ar.sync",
            )
        self.high = now
        return now


class Node:
    """A pinned offline root signs the deployment manifest. Node secrets are local."""

    def __init__(self, root=Path(".")):
        self.root = root
        self.cfg = read(root / "ar.json")
        self.name = self.cfg["name"]
        self.manifest = read(root / "trust.json")
        self.trust = verified(
            (root / "root.pub").read_bytes().hex(), "manifest", self.manifest
        )
        require(self.trust["environment"] == "lab", "ar.unqualified_deployment")
        require(integer(self.trust["epoch"], 1) and integer(self.trust["version"], 1))
        self.clock = TimeGuard(root, self.trust["time_keys"])
        self.keys = self.trust["keys"]
        pubs = (
            [x["public"] for x in self.keys.values()]
            + self.trust["time_keys"]
            + [
                self.trust["audit"],
                self.trust["policy_key"],
                self.trust["installer_key"],
                (root / "root.pub").read_bytes().hex(),
            ]
        )
        require(
            len(set(pubs)) == len(pubs) and all(hex_id(x) for x in pubs),
            "ar.reused_key",
        )
        self.policy_doc = read(root / "policy.signed")
        self.policy = verified(self.trust["policy_key"], "policy", self.policy_doc)
        equals(
            self.policy,
            epoch=self.trust["epoch"],
            tenant=self.trust["tenant"],
            environment=self.trust["environment"],
        )
        require(self.trust["policy_digest"] == digest(self.policy_doc))
        require(
            integer(self.policy["revision"], 1)
            and integer(self.policy["generation"], 1)
        )
        identities = {}
        for entry in self.keys.values():
            identities.setdefault(entry["issuer"], set()).add(entry["role"])
        for group in identities.values():
            require(
                len(group) == 1 or group == {"receiver", "outcome"}, "ar.role_overlap"
            )
        require(self.trust["authority"] != self.trust["task"])
        self.keyring = {}
        self.now()

    def now(self, floor=0):
        now = self.clock.now(floor)
        for doc in (self.trust, self.policy):
            require(
                doc["from_ms"] <= now - 250 and now + 250 < doc["until_ms"],
                "ar.policy_time",
            )
        return now

    def key(self, kid, issuer, role, now):
        entry = self.keys[kid]
        equals(entry, issuer=issuer, role=role)
        require(
            entry["from_ms"] <= now - 250
            and now + 250 < entry["until_ms"]
            and kid not in self.trust["revoked"],
            "ar.key_time",
        )
        return entry

    def sign(self, kind, audience, op, until, **fields):
        now = self.now()
        role = KINDS[kind][0]
        kid = self.cfg["signers"][role]
        k = self.key(kid, self.name, role, now)
        if kid not in self.keyring:
            sk = private(self.root / (role + ".key"))
            require(
                sk.public_key().public_bytes_raw().hex() == k["public"], "ar.wrong_key"
            )
            self.keyring[kid] = sk
        p = dict(
            v=2,
            kind=kind,
            alg="Ed25519",
            kid=kid,
            issuer=self.name,
            audience=audience,
            operation_id=op,
            issued_ms=now,
            expires_ms=min(until, k["until_ms"], self.policy["until_ms"]),
            **self.domain(),
            **fields,
        )
        types(p, kind)
        require(now + 500 < p["expires_ms"], "ar.expired")
        return govern(self.keyring[kid], kind, p)

    def domain(self):
        return {k: self.trust[k] for k in ("environment", "tenant", "epoch")}

    def verify(self, d, kind, audience, op, issuer=None):
        exact(d, "payload signature")
        p = d["payload"]
        role = types(p, kind)
        equals(p, **self.domain(), audience=audience, operation_id=op)
        if issuer is not None:
            equals(p, issuer=issuer)
        now = self.now()
        k = self.key(p["kid"], p["issuer"], role, now)
        require(
            k["from_ms"] <= p["issued_ms"] <= now + 2000
            and now + 500 < p["expires_ms"] <= k["until_ms"],
            "ar.expired",
        )
        verified(k["public"], kind, d)
        return p

    def allowed(self, i):
        require(i["action"] == "call")
        path = [
            i[x]
            for x in (
                "principal_id",
                "task",
                "gateway_id",
                "receiver_id",
                "server",
                "tool",
                "action",
            )
        ]
        require(
            path in self.policy["allow"] and path not in self.policy["deny"],
            "ar.permission",
        )
        target = self.policy["targets"][i["server"]]
        equals(target, receiver_id=i["receiver_id"])
        return target

    def installation(self, i):
        doc = self.policy["installs"][i["gateway_id"]]
        p = verified(self.trust["installer_key"], "install", doc)
        equals(
            p,
            **self.domain(),
            gateway_id=i["gateway_id"],
            review_digest=self.policy["review"],
            review_generation=self.policy["generation"],
        )
        equals(p, artifact_digest=self.policy["review"])
        require(p["from_ms"] <= self.now() - 250 and self.now() + 250 < p["until_ms"])
        return digest(doc)
