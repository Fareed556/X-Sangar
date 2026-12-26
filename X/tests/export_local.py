"""Allowlist test observations. Never archive service directories or test keys."""
from pathlib import Path
import json
import shutil
import sys

source, out = map(Path, sys.argv[1:])
out.mkdir()
shutil.copyfile(source / "results.jsonl", out / "results.jsonl")
for line in (out / "results.jsonl").read_text().splitlines():
    record=json.loads(line)
    mode,case=record["mode"],record["test"]
    if not all(x.replace("-","").isalnum() for x in [mode,case]):
        raise ValueError("unexpected test path")
    path=Path(mode)/case
    (out/path).mkdir(parents=True)
    for filename in ("trace.jsonl", "mail.jsonl", "crm.jsonl", "anchors/primary"):
        if filename=="anchors/primary" and case in ("edit","truncate"):
            continue
        (out/path/filename).parent.mkdir(exist_ok=True)
        shutil.copyfile(source/path/filename,out/path/filename)
    if case in ("T6","T6-expire"):
        task=mode+"-"+case
        journal=source/"services-gated"/"ledger"/"audit"/(task+".jsonl")
        (out/path/"audit").mkdir()
        shutil.copyfile(journal,out/path/"audit/primary.jsonl")
        queue=source/path/"queue"/task/"decisions"
        leftovers=len(list(queue.glob("*.json")))
        (out/path/"remaining.json").write_text(json.dumps({"decisions": leftovers}))
        assert leftovers==0
