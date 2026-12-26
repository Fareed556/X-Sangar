"""Optional acquisition only. No installs, no repository scripts."""
import hashlib,json,urllib.request,pathlib,os
P=pathlib.Path
repos={str(i):(name,sha) for i,name,sha in json.loads(P('X/reproduce/pins.json').read_text())}
for path,expected in json.loads(P('X/reproduce/source-lock.json').read_text()).items():
 folder,p=path.split('/',1)
 repo,sha=repos[folder[1:]]
 assert '..' not in path and not path.startswith('/')
 f=P(path)
 if f.exists():data=f.read_bytes()
 else:
  with urllib.request.urlopen(f'https://raw.githubusercontent.com/{repo}/{sha}/{p}',timeout=45) as response:data=response.read()
 if hashlib.sha256(data).hexdigest()!=expected:raise ValueError(path)
 if not f.exists():
  f.parent.mkdir(parents=True,exist_ok=True)
  f.write_bytes(data)
