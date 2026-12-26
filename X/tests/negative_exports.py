"""Exercise evidence verifiers with positive controls and mutated disposable copies."""
import gzip
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if not __debug__:
    raise RuntimeError("enable assertions")
here = Path(__file__).resolve().parent
published, signed = map(Path, sys.argv[1:])

def test(title, script, *args, failure=None):
    result = subprocess.run([sys.executable, str(here / script), *args],
                            capture_output=True, text=True, timeout=90)
    if failure:
        assert result.returncode == 1 and failure in result.stderr, result.stderr
    else:
        assert result.returncode == 0, result.stderr
    print(title, "rejected" if failure else "accepted")

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    load = root/"load"
    load.mkdir()
    for name in ("requests.jsonl", "summary.json", "mail/received.jsonl"):
        (load/name).parent.mkdir(exist_ok=True)
        shutil.copyfile(published/name,load/name)
    checker = "check_protected_load.py"
    test("intact load", checker, load)
    for name, title in (("requests.jsonl","lost acknowledgment"),
                        ("mail/received.jsonl","duplicate observation"),
                        ("summary.json","hidden missing write")):
        target=load/name
        data=target.read_bytes()
        if name=="requests.jsonl":
            records=list(map(json.loads,data.splitlines()))
            next(x for x in records if x["result"]=="Received")["result"]="TimeoutError"
            target.write_text("".join(json.dumps(x)+"\n" for x in records))
        elif name=="summary.json":
            report=json.loads(data)
            report[0]["missing"]+=1
            target.write_text(json.dumps(report))
        else:
            # Raw logs can start with discovery records. Duplicate a real delivery.
            receipt = next(line for line in data.splitlines()
                           if json.loads(line).get("tool") == "send_email")
            target.write_bytes(data.rstrip(b"\n") + b"\n" + receipt + b"\n")
        test(title, checker, load, failure="AssertionError")
        target.write_bytes(data)
    checker = "check_activation.py"
    test("intact registry", checker, signed, "check")
    with gzip.open(signed) as source:
        entries=list(map(json.loads,source))
    idx=next(n for n,x in enumerate(entries) if n and x[0]=="authority" and x[2]["payload"]["kind"]=="ISSUED")
    def altered(title, records, error):
        probe=root/"probe.gz"
        with gzip.open(probe,"wt") as out:
            for record in records:
                print(json.dumps(record),file=out)
        test(title,checker,probe,"check",failure=error)
    altered("removed issuance",entries[:idx]+entries[idx+1:],"AssertionError")
    altered("repeated issuance",entries[:idx]+entries[idx:idx+1]+entries[idx:],"AssertionError")
    entries[idx][2]["payload"]["data"]["receipt"]["payload"]["nonce"]="0"*64
    altered("changed signed receipt",entries,"InvalidSignature")
