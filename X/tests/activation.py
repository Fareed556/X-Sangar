"""Exercise real services on loopback, without personal data, credentials or external endpoints."""

import asyncio, sys, os, json, time, hashlib, sqlite3, subprocess, shutil
from pathlib import Path

if not __debug__:
    raise RuntimeError("tests require assertions")
from types import SimpleNamespace
import cluster as lab
from cluster import APP, ROOT, check, url, MODERN, LEGACY
from mesh import RemoteTools, metadata, ACCEPT
from gateway.core.activation import token, govern, ORIGIN
from gateway.core.identity import post
from gateway.core.limits import read
from gateway.core.canonical import canonical_json, digest
from gateway.core.state import project
from gateway.approval.gate import verification_key
from gateway.receiver.executor import executor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = Ed25519PrivateKey.generate
approval = token()
policy_key, root, install, audit = key(), key(), key(), key()
sources = [key(), key()]
replicas = {"mail": ["rx", "rx2"], "crm": ["ry", "ry2"], "notes": ["rz", "rz2"]}
gateways = ["g1", "g2"]
roles = {
    "auth": ["authority"],
    "broker": ["broker"],
    "ledger": ["task"],
    "reviewer": ["reviewer"],
    **{g: ["gateway"] for g in gateways},
    **{r: ["receiver", "outcome"] for group in replicas.values() for r in group},
}
mode = sys.argv[2] if len(sys.argv) > 2 else "check"


def write(p, obj):
    p.write_bytes(canonical_json(obj))


def pub(sk):
    return sk.public_key().public_bytes_raw().hex()


def refresh():
    p = dict(
        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        mono_ms=time.monotonic_ns() // 10**6,
        utc_ms=time.time_ns() // 10**6,
        error_ms=5,
    )
    write(ROOT / "new.time", [govern(x, "time", p) for x in sources])
    (ROOT / "new.time").replace(ROOT / "time.json")


async def renew():
    while True:
        refresh()
        await asyncio.sleep(10)


def launch(n):
    if n == "ledger" and mode in ("local","compat"):
        script = [APP / "ar02.py"]
    elif n in ("mail", "crm"):
        script = [APP / "tests/backend.py"]
    elif n in gateways:
        script = [APP / "x_sangar_gateway.py"]
    elif n in ("ledger", "witness", "w2"):
        script = [APP / "mesh.py", "serve"]
    else:
        script = [APP / "ar02.py"]
    env = dict(os.environ, PYTHONPATH=str(APP))
    if n in gateways:
        env.update(AEGIS_APPROVAL_KEY=approval, AEGIS_TTL="150" if mode in ("controls","queue") else "15")
    command = [sys.executable, *script]
    if n in gateways and os.environ.get("X_SANGAR_TEST_INSTALLED") == "1":
        # Verify the installed console script without shadowing its package with the checkout.
        command = [Path(sys.executable).with_name("x-sangar-mcp")]
        env.pop("PYTHONPATH", None)
    with (ROOT / n / "stderr.txt").open("ab") as f:
        lab.children[n] = subprocess.Popen(
            command, cwd=ROOT / n, env=env, stdout=f, stderr=f
        )


async def start(*names):
    async def wait(n):
        if n not in (sum(replicas.values(),[]) if mode=="compat" else replicas["notes"]):
            return await lab.wait(n)
        for _ in range(400):
            if lab.children[n].poll() != None:
                raise RuntimeError(n)
            if (ROOT / n / "control.sock").is_socket():
                return
            await asyncio.sleep(0.05)
        raise TimeoutError(n)

    for n in names:
        launch(n)
    await asyncio.gather(*(wait(n) for n in names))


async def bootstrap(stack):
    global snap, trust, policy, backends, servers
    lab.roles.extend(n for n in [*roles, "w2", "admin"] if n not in lab.roles)
    if mode not in ("load","legacy-load","compat"):
        lab.tasks[:] = lab.tasks[:4] + ["cut" + str(i) for i in range(18)]
    lab.setup()
    lab.http = await stack.enter_async_context(lab.session("client"))
    lab.operator = await stack.enter_async_context(lab.session("operator"))
    lab.cfgs["w2"].update(role="witness", peers={lab.ids["auth"]: "coordinator"})
    for s in ("mail", "crm"):
        lab.cfgs[s]["peers"] = {lab.ids[r]: "gateway" for r in replicas[s]}
    for g in gateways:
        lab.cfgs[g]["supervisors"] = {t: "lab" for t in lab.tasks}
    for n, cfg in lab.cfgs.items():
        write(ROOT / n / "service.json", cfg)
    if mode=="compat":
        await start("w2")
    else:await start("witness", "w2", "mail", "crm")
    versions = {"mail": MODERN, "crm": LEGACY, "notes": LEGACY}
    servers = {
        s: dict(url=url(rs[0]) + "/mcp", peer=rs[0], version=versions[s])
        for s, rs in replicas.items()
    }
    if mode=="compat":
        for s in replicas:servers[s]["socket"]=str(ROOT/replicas[s][0]/"control.sock")
    else:servers["notes"]["socket"] = str(ROOT / "rz/control.sock")
    backends = {
        s: dict(
            kind="http", peer=s, endpoint=dict(url=url(s) + "/mcp", version=versions[s])
        )
        for s in ("mail", "crm")
    }
    exe = str(Path(sys.executable).resolve())
    app = str(APP / "tests/notebook.py")
    (ROOT / "app").mkdir()
    backends["notes"] = dict(
        kind="stdio",
        argv=[exe, "-I", app],
        cwd=str(ROOT / "app"),
        files={p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (exe, app)},
    )
    rules = read(APP / "examples/policy.json")
    if mode=="controls":
        rules["mail"]["send_email"]["approval"]=True
        rules["crm"]["read_public"]["max_calls"]=1
        rules["$session"]={"max_approval_requests":2}
    if mode=="queue":
        rules["mail"]["send_email"]["approval"]=True
    if mode=="compat":
        app=str(APP/"tests/server.py")
        for s in ("mail","crm"):
            backends[s]=dict(kind="stdio",argv=[exe,"-I",app],cwd=str(ROOT/s),
                             files={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (exe,app)})
        rules=compat_rules
    else:rules["notes"] = {"write": dict(label="sink", approval=True)}
    snap = dict(config=servers, policy=rules, catalogs={})

    def catalog(tools):
        return {
            x.name: x.model_dump(mode="json", by_alias=True, exclude_unset=True)
            for x in tools
        }

    for s in replicas:
        if backends[s]["kind"]=="stdio":
            async with executor(SimpleNamespace(cfg=dict(backend=backends[s]))) as child:
                snap["catalogs"][s]=catalog(await child.list_tools())
        else:
            async with lab.session(replicas[s][0]) as h:
                snap["catalogs"][s]=catalog(await RemoteTools(h,backends[s]["endpoint"]).list_tools())
    review = digest(snap)
    defs = project(snap, review)["tools"]
    now = time.time_ns() // 10**6
    dates = dict(from_ms=now - 60000, until_ms=now + 7200000)
    domain = dict(environment="lab", tenant="lab", epoch=1)
    policy = dict(
        **domain,
        **dates,
        revision=1,
        generation=1,
        review=review,
        allow=[],
        deny=[],
        targets={},
        installs={},
    )
    for s, rs in replicas.items():
        tools = {}
        for tool in rules[s]:
            if mode=="compat" and not rules[s][tool]:
                # Identity can be registered. The reviewed gateway and task projection
                # omit this tool and must deny it irrespective of the assertion.
                tools[tool]=dict(definition=digest([review,snap["catalogs"][s][tool]]))
            else:tools[tool] = defs[s + "__" + tool]
            tools[tool].setdefault("approval", False)
            if s == "mail":
                tools[tool]["resources"] = {"to": ["recipient@example.invalid" if mode=="compat" else "sink@example.invalid"]}
            policy["allow"] += [
                ["lab", t, g, s, s, tool, "call"] for t in lab.tasks for g in gateways
            ]
        policy["targets"][s] = dict(
            replicas=rs,
            receiver_id=s,
            backend_id=s,
            deployment_digest=digest(backends[s]),
            catalog_digest=digest(snap["catalogs"][s]),
            tools=tools,
        )
    for g in gateways:
        policy["installs"][g] = govern(
            install,
            "install",
            dict(
                **domain,
                **dates,
                gateway_id=g,
                review_digest=review,
                review_generation=1,
                artifact_digest=review,
            ),
        )
        write(ROOT / g / "servers.json", servers)
        write(ROOT / g / "policy.json", rules)
    signed = govern(policy_key, "policy", policy)
    trust = dict(
        **domain,
        **dates,
        version=1,
        previous="",
        authority="auth",
        admin="admin",
        task="ledger",
        task_witness="witness",
        witness="w2",
        keys={},
        urls={n: url(n) for n in lab.roles},
        tls={v: k for k, v in lab.ids.items()},
        time_keys=[pub(x) for x in sources],
        audit=pub(audit),
        policy_key=pub(policy_key),
        installer_key=pub(install),
        policy_digest=digest(signed),
        revoked=[],
    )
    refresh()
    (ROOT / "auth/audit.key").write_bytes(audit.private_bytes_raw())
    (ROOT / "ledger/approval.pub").write_bytes(verification_key(approval.encode()))
    for n, signers in roles.items():
        p = ROOT / n
        cfg = dict(
            name=n,
            signers={},
            host="127.0.0.1",
            port=lab.ports[n],
            role=signers[0],
            peers=gateways,
        )
        if n == "auth":
            cfg["peers"] = [*roles, "admin"]
        if n == "broker":
            cfg.update(principals={"client": "lab"}, peers=["client"])
        if "receiver" in signers:
            s = next(s for s in replicas if n in replicas[s])
            cfg.update(
                server=s,
                backend=backends[s],
                allow=[
                    [a, b, c, d] for a, b, c, _, z, d, _ in policy["allow"] if z == s
                ],
            )
            if s == "notes" or mode=="compat":
                cfg.update(
                    socket=str(p / "control.sock"),
                    uids={g: os.getuid() for g in gateways},
                )
        for role in signers:
            sk = key()
            kid = n + "." + role
            trust["keys"][kid] = dict(**dates, issuer=n, role=role, public=pub(sk))
            cfg["signers"][role] = kid
            (p / (role + ".key")).write_bytes(sk.private_bytes_raw())
        (p / "root.pub").write_bytes(root.public_key().public_bytes_raw())
        write(p / "policy.signed", signed)
        if n == "ledger" and mode in ("local","compat"):
            cfg["role"] = "journal"
            (ROOT / "ledger/journal.key").write_text(token())
        write(p / "ar.json", cfg)
        (p / "time.json").symlink_to(ROOT / "time.json")
        (p / "peers").mkdir()
        for peer in lab.roles:
            shutil.copy(ROOT / peer / "cert.pem", p / "peers" / (peer + ".pem"))
    for n in roles:
        write(ROOT / n / "trust.json", govern(root, "manifest", trust))
    await start(
        "auth", "broker", "ledger", *(x for group in replicas.values() for x in group)
    )
    check(
        "live catalogs and reviewed snapshot",
        json.loads(lab.cli("g1", "inspect", "flow"))["snapshot"] == snap,
    )
    for g in gateways:
        lab.cli(g, "install", "flow", "--accept", review)
        for t in lab.tasks:
            if t != "flow":
                shutil.copy(
                    ROOT / g / "approved-flow.json",
                    ROOT / g / ("approved-" + t + ".json"),
                )
    if mode=="compat":return
    if mode == "local":
        import activation_local

        activation_local.prepare(sys.modules[__name__])
    else:
        for t in lab.tasks:
            await lab.admin(t, "review", digest=review)
    await start(*gateways)


async def origin(g, t, k, args, uid=None):
    s, tool = k.split("__")
    return await post(
        lab.http,
        url("broker") + "/v2/identity",
        dict(
            task=t,
            gateway_id=g,
            server=s,
            tool=tool,
            arguments=args,
            client_request_id=uid or token(),
        ),
    )


async def send(g, t, k, args, identity, client=None):
    q = dict(
        jsonrpc="2.0",
        method="tools/call",
        id=token(),
        params=dict(
            name=k, arguments=args, _meta={**metadata(MODERN), ORIGIN: identity}
        ),
    )
    headers = {
        "Accept": ACCEPT,
        "Mcp-Method": "tools/call",
        "Mcp-Name": k,
        "MCP-Protocol-Version": MODERN,
    }
    async with (client or lab.http).post(
        url(g) + "/mcp/" + t, json=q, headers=headers
    ) as r:
        if r.status != 200:
            return "HTTP" + str(r.status)
        data = await r.json()
        assert data["id"] == q["id"]
        return data["result"]["content"][0]["text"]


async def call(g, t, k, body=None, client=None):
    args = {} if body is None else dict(body=body, to="sink@example.invalid")
    return await send(g, t, k, args, await origin(g, t, k, args), client)


def notes():
    with sqlite3.connect(ROOT / "app/notes.db") as db:
        return [row[0] for row in db.execute("SELECT value FROM notes ORDER BY id")]


async def checks():
    value = await call("g1", "flow", lab.mail, "first")
    print("first result", value, flush=True)
    check("P0-P7 HTTP", value == "Received" and lab.receipts() == ["first"])
    check(
        "legacy HTTP",
        await call("g1", "flow", lab.read) == "PRIVATE-715 renews on April 9",
    )
    check(
        "cross gateway denial",
        await call("g2", "flow", lab.mail, "private") == lab.blocked
        and lab.receipts() == ["first"],
    )
    import activation_denials, activation_stdio

    await activation_denials.run(sys.modules[__name__])
    await activation_stdio.run(sys.modules[__name__])


async def main():
    async with __import__("contextlib").AsyncExitStack() as stack:
        clock = asyncio.create_task(renew())
        try:
            # Prepare client credentials before constructing the sessions.
            await bootstrap(stack)
            if mode == "load":
                lab.call = call
                await lab.load()
            elif mode == "local":
                import activation_local

                await activation_local.run(sys.modules[__name__])
            elif mode == "storage":
                import activation_storage

                await activation_storage.run(sys.modules[__name__])
            elif mode in ("gateway-cuts", "stdio-cuts"):
                import activation_faults

                await (
                    activation_faults.gateway
                    if mode == "gateway-cuts"
                    else activation_faults.stdio
                )(sys.modules[__name__])
            elif mode == "transport":
                import activation_transport

                await activation_transport.run(sys.modules[__name__])
            elif mode == "windows":
                import activation_windows

                await activation_windows.run(sys.modules[__name__])
            elif mode == "cuts":
                import activation_recovery

                await activation_recovery.run(sys.modules[__name__])
            elif mode.startswith("race"):
                import activation_http

                await activation_http.run(sys.modules[__name__], int(mode[4:]))
            else:
                await checks()
        finally:
            clock.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        for n in list(lab.children):
            lab.stop(n)
