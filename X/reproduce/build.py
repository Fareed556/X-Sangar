import pathlib,tomllib,configparser
p=pathlib.Path("r14/opentelemetry-api")
d=p/'src/opentelemetry_api-1.39.0.dist-info'
d.mkdir(exist_ok=True)
(d/'METADATA').write_text('Name: opentelemetry-api\nVersion: 1.39.0\n')
c=configparser.ConfigParser()
c.read_dict(tomllib.loads((p/'pyproject.toml').read_text())['project']['entry-points'])
with (d/'entry_points.txt').open('w') as f:c.write(f)
p=pathlib.Path("r15/src/httpx2")
v='0.0.0'
d=p/f'httpx2-{v}.dist-info'
d.mkdir(exist_ok=True)
(d/'METADATA').write_text(f'Name: httpx2\nVersion: {v}\n')
