# X-Sangar MCP

X-Sangar ships a task-bound MCP security gateway and a standalone server with five read-only utilities. They have separate commands, routes and trust boundaries.

| Command | Purpose | Access |
| --- | --- | --- |
| `x-sangar-mcp` | AR-02 Revision 2 lab gateway, also the default Docker command | Enrolled mTLS peer and independent task authorization at `/mcp/{task}` |
| `x-sangar-utilities` | Health, echo, SHA-256, UTC time and server metadata | HTTP `/mcp`, bearer token required outside loopback |
| `x-sangar-aegis` | Local task operator and gateway CLI | Role-specific local configuration |
| `x-sangar-cluster` | Cluster review, installation and service CLI | Role-specific mTLS configuration |
| `x-sangar-ar02` | Broker, authority, journal or receiver process | Private role directory and signed lab manifest |

**Migration from 1.0.0.** To keep running the five-tool HTTP service, change the startup command to `x-sangar-utilities`. The Railway config explicitly selects this command. The default command now requires an enrolled lab gateway and fails closed if enrollment is missing. No automatic fallback or credential conversion occurs.

## Quick start

Use Linux and Python 3.12 for gateway development. Run from the repository root.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install './X[test]'
python -m pip check
python -m pytest -q X/tests
```

## Protected gateway

**Lab only. Production activation remains blocked.** Start with the [isolated lab tests](docs/testing.md) to generate local roles, perform real tool calls and verify signed records. The gateway uses the private working directory of an enrolled gateway. A signed policy, peer identity, live authority, installed review and task permission are required. Human-gated calls also require a reviewer. The bind address and port come from the gateway's service configuration.

A utility token cannot grant task access. Keep gateway keys, lab output and backend credentials out of utility deployments. See [Architecture](docs/architecture.md) and [Security](SECURITY.md). No multi-host availability, exactly-once delivery or compliance claim is made.

## Standalone utilities

For local development run `x-sangar-utilities` and check `http://127.0.0.1:8000/health`. On Windows the standalone utility can be installed from PowerShell with `python -m pip install ./X`. The protected gateway depends on Linux facilities.

| Tool | Input | Result |
| --- | --- | --- |
| `health` | `{}` | `ok` |
| `echo` | `{"text":"hello"}` | Input text |
| `sha256` | `{"text":"hello"}` | SHA-256 of UTF-8 text |
| `utc_time` | `{}` | UTC timestamp |
| `server_info` | `{}` | Server version and protocol metadata |

The utility has no tool forwarding or task administration. It supports one JSON-RPC message per POST for MCP revisions `2025-11-25` and `2025-06-18`. Send `MCP-Protocol-Version` on subsequent requests for the negotiated revision. Missing headers default to `2025-11-25`. Notifications return HTTP 202 without a body.

| Utility setting | Behavior |
| --- | --- |
| `X_SANGAR_HOST` | Defaults to loopback, set to `0.0.0.0` in Docker |
| `X_SANGAR_PORT` | Explicit override, followed by the platform's `PORT`, then 8000 |
| `X_SANGAR_TOKEN` | Use a strong random secret and send `Authorization: Bearer <token>`. Keep it unset only for local development. |
| `X_SANGAR_CORS_ORIGIN` | One exact browser origin, e.g. `https://client.example`. No wildcard or trailing slash. Requests with an Origin header require a configured match. |

Use HTTPS outside local development. Keep the token in a secret manager. The public utility health endpoint returns a basic liveness response. Only a matching preflight for POST and supported headers is allowed without credentials. The subsequent request still needs the configured token.

## Docker and Railway

```bash
docker build -t x-sangar:1.1.0 .
# Set X_SANGAR_TOKEN in the calling environment first.
docker run --rm -p 127.0.0.1:8000:8000 -e X_SANGAR_TOKEN x-sangar:1.1.0 x-sangar-utilities
```

The image uses an unprivileged user. For a build host with a private CA, Docker BuildKit accepts the optional `--secret id=cabundle,src=/path/to/trusted-ca-bundle.crt` flag. This supplies public trust anchors only during wheel creation. TLS verification remains enabled.

Railway uses [railway.toml](railway.toml) to select the utility command and check `/health`. Supply `X_SANGAR_TOKEN` through the platform's secret settings and leave `X_SANGAR_PORT` unset for dynamic port assignment. Do not deploy lab credentials to Railway.

## Attribution

The gateway includes adaptations of [mcp-security-gateway](https://github.com/jaivilras/mcp-security-gateway/tree/7cd95fa731606b383b7135949a79b5f9fc1794a8). See [LICENSE](LICENSE) and [the upstream notice](X/LICENSE.upstream).
