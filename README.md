# X-Aegis

X-Aegis is an isolated MCP security gateway implementation using signed, task-bound authorization for AR-02 Revision 2.

> **Status: laboratory code. Deployment is blocked.** This repository uses disposable identities and lab fixtures. Do not point it at production services or use production credentials.

## Purpose

The project mediates MCP tool calls and requires:

- Independent signed identity for each call
- Exact binding of principal, task, gateway, receiver, server, tool, and arguments
- Signed policy, installation, catalog, and approval evidence
- An online authority decision before dispatch
- A single-receiver consume/start sequence
- Durable task and backend outcomes
- Signed audit history and crash fencing

## Repository layout

- [`X/`](X/) - source package and lab components
- [`X/gateway/`](X/gateway/) - authorization, identity, proxy, receiver, and authority code
- [`X/tests/`](X/tests/) - unit, transport, replay, race, storage, and adversarial tests
- [`AR-02-revision-2/`](AR-02-revision-2/) - specification and adversarial test plan
- [`ASSESSMENT.md`](ASSESSMENT.md) - current lab limitations and security status
- [`COVERAGE.md`](COVERAGE.md) - test coverage and unresolved cases

## Requirements

- Linux
- CPython 3.12
- TLS 1.3
- Unix sockets for supported transport tests
- Enabled Python assertions
- An isolated virtual environment

## Build

```bash
python3.12 -m venv /tmp/x-aegis-env
source /tmp/x-aegis-env/bin/activate
python -m pip install "setuptools>=77" wheel==0.48.0
bash build.sh
```

The build creates an installable Wheel under `wheel/`. The archive contains lab configuration only and is not suitable for production deployment.

## Run unit and binding checks

After installing the project:

```bash
cd X
python tests/approval_binding.py
python tests/security.py
```

## MCP entry points

The package declares these commands:

- `x-aegis-ar02` - broker, authority, journal, or receiver role
- `x-aegis` - local review, journal, and serving entry point
- `x-aegis-cluster` - distributed gateway and role entry point

Each role requires a private role-specific configuration directory and signed lab manifests. These entry points are intentionally fail-closed and have no public production defaults.

## Security boundary

This repository is not proof of production readiness. Known unresolved areas include:

- Complete mediation of every backend route
- Independent process and credential confinement
- Native backend operation-ID enforcement
- Independent time, key, witness, and backup custody
- Safe reconciliation after ambiguous or partial execution

See [ASSESSMENT.md](ASSESSMENT.md) and [COVERAGE.md](COVERAGE.md) before using the code.
