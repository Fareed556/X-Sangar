"""Deterministic task transitions. The same checks run at commit and on replay."""

import hashlib
import hmac

from gateway.core.canonical import canonical_json, digest
from gateway.core.limits import (
    MAX_SERVERS,
    MAX_SNAPSHOT,
    MAX_TOOLS,
    MAX_TTL,
    hex_id,
    integer,
    number,
    require,
    tool_name,
)
from gateway.core.model import Label, Policy, ServerRule, SessionState, ToolRule
from gateway.proxy.naming import expose, resolve, validate_server_name


def derive(key, purpose):
    require(isinstance(key, bytes) and len(key) >= 32, "key.invalid")
    return hmac.digest(key, b"X-Aegis/2.0.1/" + purpose.encode("ascii"), "sha256")


def tag(key, value):
    return hmac.new(key, canonical_json(value), hashlib.sha256).hexdigest()


def compile_rules(raw, servers):
    # $session cannot collide with a server identifier.
    require(
        isinstance(raw, dict)
        and 1 <= len(servers) <= MAX_SERVERS
        and set(raw) <= set(servers) | {"$session"},
        "policy.invalid",
    )
    limits = raw.get("$session", {})
    require(
        type(limits) is dict
        and set(limits) <= {"max_calls", "max_approval_requests"}
        and all(integer(v) for v in limits.values()),
        "policy.invalid",
    )
    rules = {}
    for server in servers:
        validate_server_name(server)
        entries = raw.get(server, {})
        require(isinstance(entries, dict), "policy.invalid")
        tools = {}
        for name, spec in entries.items():
            tool_name(name)
            if spec == {}:  # explicit unlabeled entry stays invisible and denied
                continue
            require(
                type(spec) is dict
                and not set(spec) - {"label", "approval", "max_calls"}
                and spec.get("label")
                in ("public", "sensitive_source", "sink", "untrusted_source")
                and type(spec.get("approval", False)) is bool
                and integer(spec.get("max_calls", 0)),
                "policy.invalid",
            )
            label = spec["label"]
            tools[name] = ToolRule(
                labels=frozenset() if label == "public" else frozenset([Label(label)]),
                approval_always=spec.get("approval", False),
                max_calls=spec.get("max_calls"),
            )
        rules[server] = ServerRule(trusted=True, tools=tools)
    return Policy(servers=rules, **limits)


def project(snapshot, review):
    require(
        set(snapshot) == {"config", "catalogs", "policy"}
        and digest(snapshot) == review
        and len(canonical_json(snapshot)) <= MAX_SNAPSHOT,
        "review.required",
    )
    catalogs = snapshot["catalogs"]
    require(
        isinstance(snapshot["config"], dict)
        and isinstance(catalogs, dict)
        and set(catalogs) == set(snapshot["config"]),
        "catalog.invalid",
    )
    policy = compile_rules(snapshot["policy"], catalogs)
    tools = {}
    count = 0
    for server, items in catalogs.items():
        require(type(items) is dict, "catalog.invalid")
        count += len(items)
        require(count <= MAX_TOOLS, "catalog.limit")
        for name, item in items.items():
            require(item["name"] == tool_name(name), "catalog.invalid")
            if name in policy.servers[server].tools:
                tools[expose(server, name)] = dict(
                    snapshot["policy"][server][name], definition=digest([review, item])
                )
    return dict(
        servers=sorted(catalogs),
        tools=tools,
        max_calls=policy.max_calls,
        max_approval_requests=policy.max_approval_requests,
    )


def initial():
    return dict(
        sensitive=False,
        tainted=False,
        held=[],
        review=None,
        active=False,
        generation=0,
        activation=None,
        total_calls=0,
        calls_by_tool={},
        approval_requests=0,
        approval=None,
        pending=False,
        operation=None,
    )


def session(state):
    return SessionState(
        sensitive=state["sensitive"],
        tainted=state["tainted"],
        total_calls=state["total_calls"],
        approval_requests=state["approval_requests"],
        calls_by_tool={resolve(k): v for k, v in state["calls_by_tool"].items()},
        quarantined=frozenset(state["held"]),
    )


def transition(old, rules, event, d, at):
    require(type(d) is dict and type(at) is int and at > 0)
    s = dict(old)

    def fields(*names):
        require(set(d) == set(names))

    require(old["pending"] == (event in ("result", "operator.reconciled")))
    if old.get("closing"):
        require(event == "ar.closed" and d == {"operation_id": old["closing"]})
        s.pop("closing")
        return s, rules
    if event in ("ar.intent", "ar.verified"):
        require(old["active"] and hex_id(d["operation_id"]))
        if event == "ar.intent":
            fields("operation_id", "identity_digest", "tool", "binding")
            require(
                old["activation"] is None
                and hex_id(d["identity_digest"])
                and hex_id(d["binding"])
                and d["tool"] in rules["tools"]
            )
            s.update(activation=dict(d))
        else:
            fields("operation_id", "receipt_digest", "request_digest")
            a = old["activation"]
            require(
                a
                and a["operation_id"] == d["operation_id"]
                and "receipt_digest" not in a
                and hex_id(d["receipt_digest"])
                and hex_id(d["request_digest"])
            )
            s.update(activation={**a, **d})
    elif event == "ar.abandon":
        fields("operation_id")
        require(
            old["activation"] and old["activation"]["operation_id"] == d["operation_id"]
        )
        s.update(activation=None, approval=None)
    elif event == "reviewed":
        fields("review", "rules")
        require(hex_id(d["review"]) and old["approval"] is None)
        rules = d["rules"]
        require(old["activation"] is None)
        s.update(
            review=d["review"],
            held=[],
            active=rules is not None,
            generation=old["generation"] + 1,
        )
    elif event == "activated":
        fields("rules")
        require(old["review"] and not old["active"] and isinstance(d["rules"], dict))
        rules = d["rules"]
        s.update(active=True)
    elif event == "operator.reconciled":
        fields("confirmed_head")
        require(hex_id(d["confirmed_head"]))
        s.update(
            activation=None, pending=False, operation=None, sensitive=True, tainted=True
        )
    elif event == "result":
        fields("tool", "failed", "binding")
        require(
            type(d["failed"]) is bool
            and old["operation"] == dict(tool=d["tool"], binding=d["binding"])
        )
        if old["activation"]:
            s["closing"] = old["activation"]["operation_id"]
        s.update(activation=None, pending=False, operation=None)
    elif event == "denied":
        fields("reason", "name_hash")
        require(
            hex_id(d["name_hash"])
            and isinstance(d["reason"], str)
            and 0 < len(d["reason"]) <= 128
        )
        s.update(activation=None, approval=None)
    elif event == "abandoned":
        fields("request_id")
        require(old["approval"] and old["approval"]["request_id"] == d["request_id"])
        s.update(activation=None, approval=None)
    else:
        require(old["active"] and rules)
        if event == "listed":
            fields("count")
            require(
                old["approval"] is None and integer(d["count"], 0, len(rules["tools"]))
            )
        elif event == "catalog.drift":
            fields("server", "observed")
            server = d["server"]
            require(
                server in rules["servers"]
                and server not in old["held"]
                and hex_id(d["observed"])
            )
            s.update(activation=None, held=old["held"] + [server], approval=None)
        else:
            require(event in ("pending", "dispatch"))
            name = d["tool"]
            spec = rules["tools"].get(name)
            require(
                spec and resolve(name)[0] not in old["held"] and hex_id(d["binding"])
            )
            sink = spec["label"] == "sink"
            require(not (sink and old["sensitive"]), "flow.sensitive_to_sink")
            need = spec.get("approval", False) or (sink and old["tainted"])
            total, used = old["total_calls"], old["calls_by_tool"].get(name, 0)
            require(
                rules["max_calls"] is None or total < rules["max_calls"],
                "deny.limit.session",
            )
            require(
                "max_calls" not in spec or used < spec["max_calls"], "deny.limit.tool"
            )
            pending = old["approval"]
            if event == "pending":
                fields(
                    "tool",
                    "binding",
                    "request_id",
                    "expires_at",
                    "created_at",
                    "commitment",
                )
                require(
                    need
                    and pending is None
                    and hex_id(d["request_id"], 32)
                    and hex_id(d["commitment"])
                )
                require(
                    old["approval_requests"] < rules["max_approval_requests"],
                    "deny.approval_budget",
                )
                require(
                    number(d["created_at"])
                    and number(d["expires_at"])
                    and 0 < d["expires_at"] - d["created_at"] <= MAX_TTL
                    and d["created_at"] - 2 <= at / 1e9 < d["expires_at"],
                    "approval.expired",
                )
                s.update(
                    approval=dict(d), approval_requests=old["approval_requests"] + 1
                )
            else:
                fields("tool", "binding", "grant")
                a = old["activation"]
                if a is not None:
                    require(
                        "receipt_digest" in a
                        and a["tool"] == name
                        and a["binding"] == d["binding"]
                    )
                if need:
                    require(
                        pending
                        and pending["request_id"] == d["grant"]
                        and pending["tool"] == name
                        and pending["binding"] == d["binding"]
                        and at / 1e9 < pending["expires_at"],
                        "approval.invalid",
                    )
                else:
                    require(pending is None and d["grant"] is None)
                # Charge even an uncertain dispatch. No result can undo the classification.
                s.update(
                    pending=True,
                    operation=dict(tool=name, binding=d["binding"]),
                    approval=None,
                    sensitive=old["sensitive"] or spec["label"] == "sensitive_source",
                    tainted=old["tainted"] or spec["label"] == "untrusted_source",
                    total_calls=total + 1,
                    calls_by_tool={**old["calls_by_tool"], name: used + 1},
                )
    return s, rules
