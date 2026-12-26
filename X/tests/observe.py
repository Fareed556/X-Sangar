"""Test controller probe. It can only stop this process before an observed line."""

import os, signal, sys, inspect
from pathlib import Path
import ar02
from gateway.receiver.activation import Receiver
from gateway.authority.store import Store

from gateway.core.edge import Call
import mesh

point = sys.argv[1]
if point == "RESERVED":
    sys.argv = ["mesh", "serve"]
    mesh.entry()
    raise SystemExit()
func, needle = {
    "CONSUMED": (Receiver.invoke, "challenge=token()"),
    "STARTING": (Receiver.invoke, "delworker"),
    "OUTCOME": (Receiver.invoke, "returnresult"),
    "PREPARED": (Call.run, "evidence(n,prepared,op)"),
    "REQUESTED": (Call.run, "receipt=awaitself.target.issue"),
    "ISSUED": (Call.run, "evidence(n,dict(b,receipt=receipt)"),
    "VERIFIED": (Call.run, "awaitr.checked("),
    "ARMED": (Call.run, "asyncwithasyncio.timeout(BACKEND)"),
    "split": (Store.append, "awaitself.anchor("),
}[point]
lines, first = inspect.getsourcelines(func)
(cut,) = [first + i for i, line in enumerate(lines) if needle in "".join(line.split())]


def pause(code, line):
    if line == cut and Path("observe").is_file():
        with open("observed", "x") as f:
            print(point, code.co_name, line, os.getpid(), file=f, flush=True)
            os.fsync(f.fileno())
        os.kill(os.getpid(), signal.SIGSTOP)


m = sys.monitoring
m.use_tool_id(4, "pause")
m.register_callback(4, m.events.LINE, pause)
m.set_local_events(4, func.__code__, m.events.LINE)
if func is Call.run:
    sys.argv = ["mesh", "serve"]
    mesh.entry()
else:
    # The phase belongs to this observer, not the role daemon CLI.
    sys.argv = ["x-sangar-ar02"]
    ar02.entry()
