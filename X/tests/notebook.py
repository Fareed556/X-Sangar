"""Disposable SQLite notebook MCP application. Run under an isolated interpreter."""

import json, os, sqlite3, sys

db = sqlite3.connect("notes.db")
db.execute(
    "CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, value TEXT, pid INTEGER, operation TEXT)"
)
for line in sys.stdin:
    req = json.loads(line)
    if "id" not in req:
        continue
    body = req.get("params", {})
    method = req["method"]
    if method == "initialize":
        result = dict(
            protocolVersion="2025-11-25",
            capabilities={"tools": {}},
            serverInfo={"name": "notes", "version": "1"},
        )
    elif method == "tools/list":
        result = dict(
            tools=[
                dict(
                    name="write",
                    description="Append a note",
                    inputSchema=dict(
                        type="object",
                        properties={"value": {"type": "string"}},
                        required=["value"],
                        additionalProperties=False,
                    ),
                )
            ]
        )
    elif method == "tools/call" and body["name"] == "write":
        with db:
            note = db.execute(
                "INSERT INTO notes(value,pid,operation) VALUES(?,?,?)",
                (
                    body["arguments"]["value"],
                    os.getpid(),
                    body["_meta"]["io.x-aegis/operation"],
                ),
            )
        result = dict(
            content=[dict(type="text", text=str(note.lastrowid))], isError=False
        )
    elif method == "ping":
        result = {}
    else:
        print(
            json.dumps(
                dict(
                    jsonrpc="2.0",
                    id=req["id"],
                    error=dict(code=-32601, message="unknown method"),
                )
            ),
            flush=True,
        )
        continue
    print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result=result)), flush=True)
