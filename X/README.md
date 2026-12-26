# X-Aegis 2.0.1+ar02.r2.3

**Isolated laboratory implementation. Deployment is blocked.** This build accepts a signed manifest only for the environment named `lab`. That label cannot establish isolation. Never point it at a real service or give it production keys. See [the assessment](../ASSESSMENT.md), [test coverage](../COVERAGE.md) and [reproduction instructions](../README.md) in the enclosing archive.

The legacy `deploy`, `examples` and `reproduce` assets are retained as source references. They cannot provision this protocol. The old unmanaged child launch path has been removed from local review and serving. The original unprovisioned client and service fixtures fail closed. There is no automatic downgrade or in-place database migration.

## Component map

| Component | Implemented boundary |
|---|---|
| `ar02.py` | One process per broker, authority, journal or receiver. Select from private, role-specific configuration. |
| `gateway/core/activation.py`, `identity.py` | Strict domain-separated signed evidence, private-key loading, signed policy and time samples, mutual TLS, issuer registration and direct online checks. |
| `mesh.py`, `aegis.py`, `gateway/core/edge.py`, `gateway/proxy/server.py` | Gateway ingress, review and policy checks, approval, receipt verification, dispatch and release. |
| `gateway/approval/gate.py`, `channel.py` | Original exact-call proof and separate operation-bound reviewer signature. |
| `services.py`, `journal.py`, `gateway/authority/local.py`, `task.py`, `gateway/core/state.py` | Authoritative task decisions, durable ordered events, dispatch charging, outcome seal and holds. |
| `gateway/authority/service.py`, `store.py` | Online phase machine, unique identifiers, ordered revocation, persistent signed SQLite history and compare-and-append witness. |
| `gateway/receiver/http.py`, `activation.py`, `bridge.py`, `executor.py` | Enrolled peers, live catalog and exact argument checks, atomic consumption followed by worker proof and one backend call site. SDK stdio runs inside the receiver process tree. |

## Lab request path

The independent broker accepts mTLS calls to `POST /v2/identity` with an opaque client request ID, assigned gateway, task, server, tool and arguments. It identifies the client by enrolled certificate and registers the signed assertion with the online authority. The client supplies the assertion and salt in `_meta["io.x-aegis/identity"]`. A protected ingress rejects client-supplied `io.x-aegis/ar02`. The wire model and signing domain are in `gateway/core/activation.py`. The gateways contact the task service and online authority over separate authenticated connections. Review and installation must match the signed policy. Human-gated requests use the existing spool and a reviewer-only key.

The gateway records its signed request via the authority and sends the same bytes to `POST /v2/activations`. It compares the receiver signature and exact stored receipt before requesting task dispatch. The receiver resolves references directly, checks the request and call, and spends the receipt through the authorization service. A transient signing key and the same live WebSocket bind consumption to the ensuing start. The receiver forwards an operation reference to the backend. It checks and signs an outcome. Result release requires both the durable task result and the authority's completion. See `tests/activation.py` for the actual ephemeral configurations and peer enrollments.

An unresolved operation may leave the task blocked indefinitely. Preserve evidence and isolate the lab. Never edit the history, delete a pending marker, reset the witness or resubmit an uncertain effect. There is no approved distributed recovery procedure in this build.
