set -ex
: "${VIRTUAL_ENV:?Activate an isolated lab virtual environment first}"
export PYTHONDONTWRITEBYTECODE=1
export SOURCE_DATE_EPOCH=1798156800
python -m pip wheel --no-cache-dir --no-build-isolation --no-deps ./X -w wheel
python -m pip install --no-cache-dir --no-deps --force-reinstall wheel/*.whl
python -m pip check
python -m zipfile -t wheel/*.whl
python - <<'PY'
import zipfile,pathlib,importlib.metadata
assert importlib.metadata.version("x-aegis-mcp")=="2.0.1+ar02.r2.3"
with zipfile.ZipFile(next(pathlib.Path("wheel").glob("*.whl"))) as z:
    sources = list(pathlib.Path('X').glob("*.py"))+list(pathlib.Path("X/gateway").rglob("*.py"))
    assert set(p.relative_to('X').as_posix() for p in sources)=={p for p in z.namelist() if p.endswith(".py")}
    for p in sources:
        assert z.read(p.relative_to('X').as_posix())==p.read_bytes()
    print(len(sources),"wheel modules identical to source")
PY
