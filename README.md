# X-Sangar MCP

X-Sangar is a deployable HTTP MCP server for agents, automation tools, browser extensions, and MCP-compatible chat clients.

It exposes safe read-only utilities and server metadata over a JSON-RPC MCP endpoint. The original X-Aegis protocol code remains available for advanced security work, but it is not required to run the MCP server.

## Features

- HTTP MCP endpoint at `/mcp`
- Health endpoint at `/health`
- Optional bearer-token authentication
- Optional CORS for browser clients
- Docker deployment
- Tools: `health`, `echo`, `sha256`, `utc_time`, and `server_info`

## Local start

Requirements: Python 3.12+.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ./X
x-sangar-mcp
```

The server listens on `127.0.0.1:8000` by default.

Open:

- `http://127.0.0.1:8000/health`
- MCP: `http://127.0.0.1:8000/mcp`

## Remote/public start

```powershell
$env:X_SANGAR_HOST="0.0.0.0"
$env:X_SANGAR_PORT="8000"
$env:X_SANGAR_TOKEN="replace-with-a-long-random-token"
x-sangar-mcp
```

Send this header to `/mcp`:

```text
Authorization: Bearer replace-with-a-long-random-token
```

For browser-extension clients, set an allowed origin:

```powershell
$env:X_SANGAR_CORS_ORIGIN="https://your-extension-or-frontend.example"
```

Leave `X_SANGAR_TOKEN` unset only for local development.

## Docker

```bash
docker build -t x-sangar-mcp .
docker run --rm -p 8000:8000 -e X_SANGAR_HOST=0.0.0.0 -e X_SANGAR_TOKEN=replace-with-a-long-random-token x-sangar-mcp
```

## MCP tools

| Tool | Input | Purpose |
|---|---|---|
| `health` | `{}` | Basic server status |
| `echo` | `{"text":"..."}` | Return text for a connectivity test |
| `sha256` | `{"text":"..."}` | Hash text with SHA-256 |
| `utc_time` | `{}` | Return the current UTC timestamp |
| `server_info` | `{}` | Return server name and protocol capabilities |

## Project layout

- `X/x_sangar_mcp.py` - HTTP MCP server
- `X/gateway/` - advanced X-Aegis authorization modules
- `X/tests/` - compatibility tests

## Security

This server exposes safe utilities only. Deploy behind HTTPS and use a strong bearer token outside localhost. Do not expose an unauthenticated public instance.
