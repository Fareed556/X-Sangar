"""Offline verification without importing gateway code. Export reads only a stopped lab."""

import collections, gzip, hashlib, sqlite3, sys, json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if not __debug__:
    raise RuntimeError("enable assertions")


def canonical(obj):
    return json.dumps(
        obj, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def verify(key, kind, signed):
    data = signed["payload"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        bytes.fromhex(signed["signature"]),
        b"X-Aegis/AR-02/v2/" + kind.encode() + b"\0" + canonical(data),
    )
    return data


def export(root, out):
    def db(path):
        return sqlite3.connect((root / path).resolve().as_uri() + "?mode=ro", uri=True)

    def read(path):
        return json.loads((root / path).read_bytes())

    with gzip.open(out, "wb") as f:

        def emit(row):
            f.write(canonical(row) + b"\n")

        emit(
            dict(
                root=(root / "auth/root.pub").read_bytes().hex(),
                manifest=read("auth/trust.json"),
                policy=read("auth/policy.signed"),
            )
        )
        events = db("auth/registry.db").execute(
            "SELECT seq,record FROM history ORDER BY seq"
        )
        heads = iter(
            db("w2/events.db").execute(
                "SELECT seq,head FROM events WHERE task='ar02' ORDER BY seq"
            )
        )
        for seq, raw in events:
            doc = json.loads(raw)
            assert canonical(doc) == raw
            emit(["authority", seq, doc, next(heads, None)])
        assert next(heads, None) is None
        for t, n, head, raw in db("ledger/events.db").execute(
            "SELECT task,seq,head,doc FROM events ORDER BY task,seq"
        ):
            d = json.loads(raw)
            emit(
                [
                    "task",
                    t,
                    n,
                    head,
                    d["event"],
                    d["details"].get("operation_id"),
                    d["state"]["pending"],
                ]
            )
        for server in ("mail", "crm"):
            with (root / server / "received.jsonl").open() as stream:
                for row in map(json.loads, stream):
                    if "tool" in row:
                        emit(["native", server, row["tool"], digest(row["args"]), None])
        for value, op in db("app/notes.db").execute(
            "SELECT value,operation FROM notes ORDER BY id"
        ):
            emit(["native", "notes", "write", digest(dict(value=value)), op])


def check(path, mode):
    order = "REGISTERED PREPARED REQUESTED ISSUED ARMED CONSUMED STARTING OUTCOME COMPLETE".split()
    roles = dict(
        identity="broker",
        intent="task",
        request="gateway",
        reviewer="reviewer",
        receipt="receiver",
        dispatch="task",
        outcome="outcome",
    )
    events = collections.Counter()
    issued = set()
    tasks = {}
    spent = set()
    ops = {}
    held = set()
    active = collections.Counter()
    high = collections.Counter()
    max_span_ms = 0
    expected = collections.Counter()
    actual = collections.Counter()
    notes = set()
    seq = at = 0
    head = ""
    split = 0
    with gzip.open(path, "rb") as f:
        hdr = json.loads(next(f))
        manifest = verify(hdr["root"], "manifest", hdr["manifest"])
        assert manifest["policy_digest"] == digest(hdr["policy"])
        policy = verify(manifest["policy_key"], "policy", hdr["policy"])
        for line in f:
            kind, *row = json.loads(line)
            if kind == "task":
                t, n, h, e, op, pending = row
                tasks[t, n] = (h, e, op)
                if pending:
                    held.add(t)
                else:
                    held.discard(t)
                continue
            if kind == "native":
                server, tool, arg_hash, op = row
                actual[server, tool] += 1
                if server == "notes":
                    assert op not in notes and op in ops and "start" in ops[op]
                    notes.add(op)
                continue
            assert kind == "authority" and not split
            n, doc, checkpoint = row
            p = verify(manifest["audit"], "history", doc)
            assert p["seq"] == n == seq + 1 and p["prev"] == head and p["at"] >= at
            seq, head, at = n, digest(doc), p["at"]
            if checkpoint is None:
                split += 1
                assert mode == "cuts" and p["kind"] == "REGISTERED"
                continue
            assert checkpoint == [seq, head]
            phase, op, data = p["kind"], p["op"], p["data"]
            events[phase] += 1
            if phase == "manifest":
                assert data["hash"] == digest(hdr["manifest"])
            if phase in ("manifest", "reject", "revoke"):
                continue
            operation = ops.setdefault(op, {"index": 0})
            if phase == "CANCELLED":
                assert operation["index"] in range(1, 6)
                operation["index"] = -1
                continue
            assert phase == order[operation["index"]] and operation["index"] >= 0
            operation["index"] += 1
            assert not spent.intersection(p["unique"]) and len(set(p["unique"])) == len(
                p["unique"]
            )
            spent.update(p["unique"])
            for k, v in data.items():
                assert k not in operation
                if k in roles and v:
                    payload = v["payload"]
                    entry = manifest["keys"][payload["kid"]]
                    assert (
                        entry["issuer"] == payload["issuer"]
                        and entry["role"] == roles[k]
                    )
                    assert verify(entry["public"], k, v)["operation_id"] == op
                    assert (
                        payload["kind"] == k
                        and payload["issued_ms"] <= at + 2000
                        and payload["expires_ms"] > at
                    )
                    assert all(
                        payload[key] == manifest[key]
                        for key in ("epoch", "environment", "tenant")
                    )
                    for ref in ("identity", "intent", "request", "receipt", "dispatch"):
                        if ref + "_digest" in payload:
                            assert digest(operation[ref]) == payload[ref + "_digest"]
                operation[k] = v
            if mode in {"load", "cluster"} and phase in {"PREPARED", "COMPLETE"}:
                intent = operation["intent"]["payload"]
                if intent["task"].startswith("lane"):
                    gateway = intent["gateway_id"]
                    if phase == "PREPARED":
                        operation["_prepared_at"] = at
                        active[gateway] += 1
                        high[gateway] = max(high[gateway], active[gateway])
                    else:
                        active[gateway] -= 1
                        max_span_ms = max(max_span_ms, at - operation["_prepared_at"])
                    assert 0 <= active[gateway] <= 3
            if phase == "REGISTERED":
                ident = data["identity"]["payload"]
                scope = [
                    ident[x]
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
                assert scope in policy["allow"] and scope not in policy["deny"]
            if phase == "PREPARED":
                a = data["intent"]["payload"]
                assert (
                    a["review_digest"] == policy["review"]
                    and a["review_generation"] == policy["generation"]
                )
                assert (
                    a["call_commitment"]
                    == operation["identity"]["payload"]["call_commitment"]
                )
                assert a["reviewer_digest"] == (
                    digest(data["reviewer"]) if data["reviewer"] else None
                )
            if phase == "ISSUED":
                rec = data["receipt"]["payload"]
                assert (
                    rec["receipt_id"] not in issued
                    and rec["nonce"] == operation["request"]["payload"]["nonce"]
                )
                issued.add(rec["receipt_id"])
            if phase == "STARTING":
                ident = operation["identity"]["payload"]
                expected[ident["server"], ident["tool"]] += 1
            if phase == "OUTCOME":
                result = data["outcome"]["payload"]
                assert (
                    result["start_decision_id"] == operation["start"]
                    and result["consume_decision_id"] == operation["consume"]
                )
    for op, b in ops.items():
        for k, e in [("intent", "ar.intent"), ("dispatch", "dispatch")]:
            if k in b:
                a = b[k]["payload"]
                h, event, op_id = tasks[a["task"], a["task_seq"]]
                assert (
                    h == a["task_head"]
                    and event == e
                    and (k != "intent" or op == op_id)
                )
        if "sealed_head" in b:
            d = b["dispatch"]["payload"]
            h, event, _ = tasks[d["task"], d["task_seq"] + 1]
            assert (
                event == "result"
                and h == b["sealed_head"]
                and digest(b["outcome"]) == b["outcome_digest"]
            )
            assert tasks[d["task"], d["task_seq"] + 2][1:] == ("ar.closed", op)
    print("history", seq, head, "unanchored suffix", split)
    print("anchored counts", dict(events), "pending tasks", sorted(held))
    print(
        "starts",
        dict(expected),
        "observations",
        dict(actual),
        "ID-linked SQLite writes",
        len(notes),
    )
    if mode in {"load", "cluster"}:
        print("lane PREPARED through COMPLETE peaks", dict(high), "max ms", max_span_ms)
        assert len(high) == 2 and not any(active.values())
        assert not events["CANCELLED"]
    assert split == int(mode == "cuts")
    if mode == "cuts":
        assert (
            len(held) == 11
            and expected["mail", "send_email"] - actual["mail", "send_email"] == 3
        )
        expected["mail", "send_email"] -= 3
    elif mode == "cluster":
        assert held == {"fence"}
        crash = json.loads((path.parent / path.name.split(".jsonl")[0] / "crash-hold.json").read_bytes())
        marker = crash["state"]["activation"]
        stuck = ops[marker["operation_id"]]
        assert stuck["index"] == order.index("COMPLETE")
        assert stuck["intent"]["payload"]["task"] == "fence"
        assert digest(stuck["receipt"]) == marker["receipt_digest"]
        assert events["ARMED"] == events["CONSUMED"] == events["STARTING"] == events["OUTCOME"] == events["COMPLETE"] + 1
    elif mode == "gateway":
        assert (
            len(held) == 3
            and events["ARMED"] - events["CONSUMED"] == 3
            and events["CANCELLED"] == 12
        )
    elif mode == "stdio":
        assert (
            len(held) == 9
            and expected["notes", "write"] - actual["notes", "write"] == 3
            and events["CONSUMED"] - events["STARTING"] == 3
        )
        expected["notes", "write"] -= 3
    elif mode == "windows":
        assert (
            len(held) == 4
            and events["CONSUMED"] - events["STARTING"] == 2
            and events["revoke"] == 5
        )
    else:
        assert (
            not held
            and events["ARMED"]
            == events["CONSUMED"]
            == events["STARTING"]
            == events["OUTCOME"]
            == events["COMPLETE"]
        )
    assert expected == actual and len(notes) == actual["notes", "write"]
    if mode == "race":
        assert events["ISSUED"] == events["COMPLETE"] == 300
    print(
        "Signature, chain, operation order and aggregate observations matched. HTTP fixture lacks native operation IDs."
    )


if __name__ == "__main__":
    path = Path(sys.argv[1])
    if len(sys.argv) > 3:
        export(Path(sys.argv[3]), path)
    check(path, sys.argv[2])
