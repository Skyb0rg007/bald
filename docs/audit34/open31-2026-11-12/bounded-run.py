#!/usr/bin/env python3
"""Run one task serially and reap its orphaned worker children."""
import ctypes
import os
import subprocess
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
    raise OSError(ctypes.get_errno(), "cannot enable task child reaping")
env = dict(os.environ, RAYON_NUM_THREADS="1", RUST_TEST_THREADS="1")
process = subprocess.run(sys.argv[1:], env=env)
deadline = time.monotonic() + 10
reaped = 0
while True:
    try:
        pid, _ = os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        break
    if pid:
        reaped += 1
    elif time.monotonic() >= deadline:
        print("Task still has live adopted workers; inspect before further jobs", file=sys.stderr)
        break
    else:
        time.sleep(0.02)
if reaped:
    print(f"Task resource cleanup reaped {reaped} exited workers", file=sys.stderr)
raise SystemExit(process.returncode)
