"""Single-writer authenticated event store with external compare-and-append."""

import asyncio, fcntl, sqlite3
from gateway.core.activation import verified, govern, private, wire
from gateway.core.canonical import digest, canonical_json
from gateway.core.limits import require


class Store:
    def __init__(self, node, http):
        self.node, self.http = node, http
        self.lock = asyncio.Lock()
        self.file = (node.root / "writer.lock").open("ab")
        fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.db = sqlite3.connect(node.root / "registry.db", isolation_level=None)
        require(self.db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",))
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY,record BLOB NOT NULL)"
        )
        require(self.db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        self.version = self.db.execute("PRAGMA data_version").fetchone()
        self.changes = self.db.total_changes
        self.sk = private(node.root / "audit.key")
        self.pub = node.trust["audit"]
        require(self.sk.public_key().public_bytes_raw().hex() == self.pub)
        self.url = node.trust["urls"][node.trust["witness"]] + "/head/ar02"
        self.n, self.head, self.at = 0, "", 0
        self.records = {}
        self.ids = set()
        self.disabled = set()
        self.broken = True
        self.seen_keys = {}
        self.manifest = None
        self.rev = 0
        for seq, raw in self.db.execute("SELECT seq,record FROM history ORDER BY seq"):
            r = wire(raw, 131072)
            p = verified(self.pub, "history", r)
            require(
                seq == self.n + 1 == p["seq"]
                and p["prev"] == self.head
                and p["at"] >= self.at
            )
            self.apply(r)
        self.startup_n = self.n

    def apply(self, r):
        p = r["payload"]
        self.n, self.head, self.at = p["seq"], digest(r), p["at"]
        if p["kind"] == "manifest":
            self.manifest = p["data"]
            for kid, fingerprint in self.manifest["key_ids"].items():
                require(
                    self.seen_keys.setdefault(kid, fingerprint) == fingerprint,
                    "ar.key_reassigned",
                )
        elif p["kind"] == "revoke":
            self.disabled.add(p["data"]["subject"])
            self.rev += 1
        elif p["kind"] != "reject":
            rec = self.records.setdefault(p["op"], dict(data={}, first=self.n))
            from gateway.authority.service import CHAIN

            phase = rec.get("phase")
            if p["kind"] == "CANCELLED":
                require(
                    phase in ("REGISTERED", "PREPARED", "REQUESTED", "ISSUED", "ARMED")
                )
            else:
                require((phase, p["kind"]) in CHAIN.values(), "ar.history_phase")
            require(not set(rec["data"]).intersection(p["data"]), "ar.history_overlap")
            rec["data"].update(p["data"])
            rec["phase"] = p["kind"]
            rec["seq"] = self.n
            for uid in p["unique"]:
                require(uid not in self.ids)
                self.ids.add(uid)

    def clean(self):
        require(
            not self.broken
            and self.version == self.db.execute("PRAGMA data_version").fetchone()
            and self.changes == self.db.total_changes,
            "ar.fence",
        )
        self.node.now(self.at)

    async def anchor(self, prev=None):
        arg = (
            {}
            if prev is None
            else {"json": dict(seq=self.n, head=self.head, prev=prev)}
        )
        async with self.http.request(
            "GET" if prev is None else "POST", self.url, allow_redirects=False, **arg
        ) as r:
            require(
                r.status == 200 and await r.json() == dict(seq=self.n, head=self.head),
                "ar.witness",
            )

    async def start(self):
        await self.anchor()
        self.broken = False
        self.clean()
        t = self.node.trust
        key_ids = {
            kid: digest([entry["issuer"], entry["role"], entry["public"]])
            for kid, entry in t["keys"].items()
        }
        require(
            all(
                k not in self.seen_keys or self.seen_keys[k] == v
                for k, v in key_ids.items()
            ),
            "ar.key_reassigned",
        )
        if self.manifest:
            require(
                not (set(self.seen_keys) - set(self.manifest["key_ids"])).intersection(
                    key_ids
                ),
                "ar.retired_key",
            )
        current = dict(
            key_ids=key_ids,
            version=t["version"],
            epoch=t["epoch"],
            hash=digest(self.node.manifest),
        )
        if self.manifest != current:
            if self.manifest:
                require(
                    t["version"] > self.manifest["version"]
                    and t["epoch"] > self.manifest["epoch"]
                    and t["previous"] == self.manifest["hash"],
                    "ar.rollback",
                )
            else:
                require(self.n == 0 and t["version"] == 1 and t["previous"] == "")
            await self.append("manifest", "", current)

    async def append(self, kind, op, data, unique=()):
        self.clean()
        require(
            not self.ids.intersection(unique) and len(set(unique)) == len(unique),
            "ar.replay",
        )
        p = dict(
            seq=self.n + 1,
            at=self.node.now(self.at),
            prev=self.head,
            op=op,
            kind=kind,
            data=data,
            unique=list(unique),
        )
        r = govern(self.sk, "history", p)
        raw = canonical_json(r)
        require(len(raw) <= 131072)
        self.broken = True
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.version == self.db.execute("PRAGMA data_version").fetchone())
            self.db.execute("INSERT INTO history VALUES(?,?)", (p["seq"], raw))
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        self.changes = self.db.total_changes
        self.apply(r)
        await self.anchor(p["prev"])
        self.broken = False
        self.clean()
