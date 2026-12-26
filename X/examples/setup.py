from pathlib import Path
import sys, json, shutil, os
os.umask(0o077)
base=Path(sys.argv[1]).resolve()
base.mkdir(parents=True,exist_ok=False)
here=Path(__file__).resolve().parent
shutil.copy(here/"policy.json",base/"policy.json")
servers={name:["{python}",str(here.parent/"tests/server.py"),name,str(base)] for name in ("crm","mail")}
(base/"servers.json").write_text(json.dumps(servers,indent=2))
