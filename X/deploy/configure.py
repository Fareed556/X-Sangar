"""Offline configuration compiler. Takes a reviewed inventory and public leaf certificates only."""
import json, sys, ssl, hashlib, re, os
from pathlib import Path
os.umask(0o077)
source=Path(sys.argv[1]).resolve()
hosts=json.loads((source/"inventory.json").read_text())
out=Path(sys.argv[2])
out.mkdir()
def fp(name):
    der=ssl.PEM_cert_to_DER_cert((source/(name+".pem")).read_text())
    return hashlib.sha256(der).hexdigest()
for name,item in hosts.items():
    if not re.fullmatch("[a-z0-9-]+",name):
        raise ValueError(name)
    instance=out/name
    instance.mkdir()
    peers=item.pop("peers",{})
    pins={fp(k):v for k,v in peers.items()}
    if len(pins)!=len(peers):
        raise ValueError("Do not share client certificates")
    (instance/"service.json").write_text(json.dumps(dict(item,peers=pins),indent=2))
