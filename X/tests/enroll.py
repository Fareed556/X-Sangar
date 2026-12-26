"""Run the actual operator or installation CLI for each disposable test task."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if not __debug__:
    raise RuntimeError("enable assertions")
role, expected, *tasks = sys.argv[1:]
assert tasks and len(set(tasks)) == len(tasks)
if role == "owner":
    import aegis
    for task in tasks:
        for args in (["init", ".", task], ["review", ".", task, "--accept", expected]):
            sys.argv = ["x-aegis", *args]
            aegis.entry()
elif role == "gateway":
    import mesh
    for task in tasks:
        sys.argv = ["x-aegis-cluster", "install", task, "--accept", expected]
        mesh.entry()
else:
    raise ValueError(role)
print(json.dumps(dict(role=role, tasks=len(tasks), digest=expected)))
