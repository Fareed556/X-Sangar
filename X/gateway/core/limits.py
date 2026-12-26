"""Shared bounds for the two transports and both authorities."""

import json
import math
import re
import time

from gateway.core.canonical import canonical_json

MAX_BODY = 1 << 20
MAX_RESPONSE = 2 << 20
MAX_SNAPSHOT = 4 << 20
MAX_TOOLS = 1024
MAX_SERVERS = 32
MAX_PAGES = 100
MAX_TTL = 300
CATALOG = 8
CATALOG_ALL = 24
BACKEND = 12
RPC = 15
QUEUE = 20
# A gateway waiter owns no approval, receipt, task lease or backend slot.
# Reserve two ledger-queue intervals before admission across the two layers.
ADMISSION_WAIT = 2 * QUEUE
# Room for admission, witness checks, live recheck, dispatch and result.
TRANSACTION = QUEUE + 2 * CATALOG_ALL + MAX_TTL + BACKEND + 8 * RPC
LEASE = TRANSACTION + 10
INGRESS = QUEUE + ADMISSION_WAIT + LEASE + 10


class Closed(Exception):
    """Only stable, non-sensitive codes may cross the client boundary."""


def require(condition, reason="state.invalid"):
    if not condition:
        raise Closed(reason)


def unique(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, "duplicate.key")
        obj[k] = v
    return obj


def parse(data, limit=MAX_BODY):
    try:
        require(len(data) <= limit, "input.size")
        value = json.loads(
            data.decode("utf8") if isinstance(data, (bytes, bytearray)) else data,
            object_pairs_hook=unique,
        )
        require(len(canonical_json(value)) <= limit, "input.size")
        return value
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise Closed("input.invalid") from exc


def read(path, limit=MAX_SNAPSHOT):
    with path.open("rb") as f:
        return parse(f.read(limit + 1), limit)


def integer(n, low=0, high=2**53 - 1):
    return type(n) is int and low <= n <= high


def number(n):
    return integer(n, -(2**53 - 1)) or type(n) is float and math.isfinite(n)


def hex_id(value, size=64):
    return (
        isinstance(value, str)
        and len(value) == size
        and re.fullmatch("[a-f0-9]+", value)
    )


def tool_name(name):
    require(
        isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name),
        "catalog.name",
    )
    return name


def validate_rpc(q):
    require(
        type(q) is dict
        and q.get("jsonrpc") == "2.0"
        and isinstance(q.get("method"), str)
        and set(q) <= {"jsonrpc", "method", "id", "params"},
        "rpc.invalid",
    )
    p = q.get("params", {})
    require(type(p) is dict and type(p.get("_meta", {})) is dict, "rpc.params")
    if "id" in q:
        i = q["id"]
        require(
            integer(i, -(2**53 - 1)) or isinstance(i, str) and len(i) <= 256, "rpc.id"
        )
    else:
        require(q["method"].startswith("notifications/"), "rpc.id")
    if q["method"] == "tools/call":
        require(
            isinstance(p.get("name"), str)
            and 0 < len(p["name"]) <= 162
            and type(p.get("arguments", {})) is dict,
            "rpc.call",
        )
    return q


class Catalog:
    def __init__(self):
        self.items = {}
        self.size = 0
        self.cursors = set()

    def add(self, tool):
        name = tool_name(tool.name)
        require(name not in self.items, "catalog.duplicate")
        self.size += len(
            canonical_json(
                tool.model_dump(mode="json", by_alias=True, exclude_unset=True)
            )
        )
        require(
            self.size <= MAX_RESPONSE and len(self.items) < MAX_TOOLS, "catalog.limit"
        )
        self.items[name] = tool

    def advance(self, cursor):
        require(
            isinstance(cursor, str)
            and 0 < len(cursor) <= 1024
            and cursor not in self.cursors,
            "catalog.cursor",
        )
        self.cursors.add(cursor)


class Clock:
    """Detect in-process steps and cross-restart regressions against authenticated time."""

    def __init__(self):
        self.wall = time.time_ns()
        self.mono = time.monotonic_ns()
        self.last = self.wall

    def now(self, floor=0):
        wall, mono = time.time_ns(), time.monotonic_ns()
        require(
            wall >= max(self.last, floor)
            and mono >= self.mono
            and abs((wall - self.wall) - (mono - self.mono)) <= 2_000_000_000,
            "clock.unsafe",
        )
        self.last = wall
        return wall
