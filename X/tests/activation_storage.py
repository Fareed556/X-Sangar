"""Destructive faults confined to throwaway copies of the lab registry and task database."""

import asyncio, sqlite3, sys, json
from cluster import ROOT, APP, check
import cluster as lab
from gateway.core.activation import token, govern
from gateway.core.limits import read, Closed
from gateway.core.canonical import digest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


async def run(test):
    async def denied_start(role, needle):
        path = ROOT / role / "stderr.txt"
        pos = path.stat().st_size
        test.launch(role)
        p = lab.children[role]
        rc = await asyncio.to_thread(p.wait, 25)
        check(
            role + " start refused " + needle,
            rc != 0 and needle in path.read_text()[pos:],
        )
        lab.stop(role)

    async def positive(name):
        check(name, await test.call("g1", "flow", lab.pub) == "Open Monday")

    await positive("storage control")
    # Copy a consistent earlier SQLite snapshot into an authenticated encrypted container.
    path = ROOT / "auth/registry.db"
    db = sqlite3.connect(path)
    snapshot = sqlite3.connect(ROOT / "past.db")
    db.backup(snapshot)
    snapshot.close()
    db.close()
    enc = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = bytes.fromhex(token())[:12]
    data = (ROOT / "past.db").read_bytes()
    ciphertext = enc.encrypt(nonce, data, b"lab/1")
    (ROOT / "past.enc").write_bytes(ciphertext)
    try:
        enc.decrypt(nonce, ciphertext[:-1], b"lab/1")
    except InvalidTag:
        pass
    else:
        raise AssertionError("accepted truncated archive")
    await positive("advanced past backup")
    lab.stop("auth")
    # Consolidate WAL before switching files. Keep the intact snapshot for subsequent controls.
    with sqlite3.connect(path) as db:
        assert db.execute("pragma wal_checkpoint(truncate)").fetchone()[0] == 0
    db.close()
    latest = path.read_bytes()
    path.write_bytes(enc.decrypt(nonce, (ROOT / "past.enc").read_bytes(), b"lab/1"))
    await denied_start("auth", "ar.witness")
    path.write_bytes(latest)
    with sqlite3.connect(path) as db:
        raw = json.loads(
            db.execute("SELECT record FROM history WHERE seq=2").fetchone()[0]
        )
        raw["signature"] = "0" * 128
        from gateway.core.canonical import canonical_json

        db.execute("UPDATE history SET record=? WHERE seq=2", (canonical_json(raw),))
    db.close()
    await denied_start("auth", "ar.signature")
    path.write_bytes(latest)
    await test.start("auth")
    await positive("intact latest registry")
    # Start another writer against the same real store. File lock must win before opening a listener.
    proc = await asyncio.create_subprocess_exec(
        sys.executable, APP / "ar02.py", cwd=ROOT / "auth", stderr=-1
    )
    _, error = await proc.communicate()
    check(
        "second local writer denied",
        proc.returncode != 0 and b"BlockingIOError" in error,
    )
    lab.stop("auth")
    manifest = ROOT / "auth/trust.json"
    first = read(manifest)

    def publish(t):
        test.write(manifest, govern(test.root, "manifest", t))

    changed = dict(test.trust, version=2, epoch=2, previous=digest(first))
    next_policy = dict(test.policy, epoch=2, revision=2)
    pd = govern(test.policy_key, "policy", next_policy)
    changed["policy_digest"] = digest(pd)
    key_id = "g1.gateway"
    changed["keys"] = dict(test.trust["keys"])
    changed["keys"][key_id] = dict(changed["keys"][key_id], public=test.pub(test.key()))
    original = (ROOT / "auth/policy.signed").read_bytes()
    test.write(ROOT / "auth/policy.signed", pd)
    publish(changed)
    await denied_start("auth", "ar.key_reassigned")
    changed["keys"] = test.trust["keys"]
    changed["previous"] = token()
    publish(changed)
    await denied_start("auth", "ar.rollback")
    manifest.write_bytes(canonical_json(first))
    (ROOT / "auth/policy.signed").write_bytes(original)
    await test.start("auth")
    await positive("post-rotation rejection")
    # Deliberately lose a witness. A locally committed suffix must not become a permission.
    lab.stop("w2")
    try:
        await test.origin("g1", "flow", lab.pub, {})
    except Closed:
        pass
    else:
        raise AssertionError("offline witness accepted")
    await test.start("w2")
    lab.stop("auth")
    await denied_start("auth", "ar.witness")
