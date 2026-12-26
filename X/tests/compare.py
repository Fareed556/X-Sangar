"""Observe the same approval and dispatch cases in two real run.py output trees."""

import json
import sys
from pathlib import Path

for name in sys.argv[1:]:
    root = Path(name)
    print(root)
    for path in sorted(root.glob("*/T6")):
        archived=path/"audit/primary.jsonl"
        if archived.is_file():
            journal=archived
            decisions=(json.loads((path/"remaining.json").read_bytes())["decisions"]
                       if (path/"remaining.json").exists() else len(list((path/"queue/primary/decisions").glob("*.json"))))
        else:
            task=path.parent.name+"-T6"
            journal=root/"services-gated"/"ledger"/"audit"/(task+".jsonl")
            decisions=len(list((path/"queue"/task/"decisions").glob("*.json")))
        events = [
            json.loads(x)
            for x in journal.read_text().splitlines()
        ]
        dispatch = next(r for r in events if r["event"] == "dispatch")
        final = events[-1]["state"]
        print(
            path.parent.name,
            "dispatch pending",
            dispatch["state"].get("pending"),
            "approval count",
            final.get("approval_requests"),
            "calls",
            final.get("total_calls"),
            "leftover decisions",
            decisions,
        )
