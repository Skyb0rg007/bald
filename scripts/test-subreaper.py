#!/usr/bin/env python3
"""Run Linux test commands while reaping their orphaned descendants."""
import ctypes
import os
import signal
import subprocess
import sys


def run(command):
    if not command:
        raise ValueError('a test command is required')
    # Linux's subreaper adopts orphan descendants even when PID 1 is a
    # container placeholder that never waits for its children.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    environment = dict(os.environ, BALD_TEST_SUBREAPER='1')
    child = None
    pending = []

    def forward(signum, _frame):
        if child is None:
            pending.append(signum)
            return
        try:
            os.killpg(child.pid, signum)
        except ProcessLookupError:
            pass

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, forward)
    child = subprocess.Popen(command, env=environment, start_new_session=True)
    for signum in pending:
        forward(signum, None)
    result = None
    while True:
        try:
            pid, status = os.waitpid(-1, 0)
        except InterruptedError:
            continue
        except ChildProcessError:
            break
        if pid == child.pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            result = child.returncode
    if result is None:
        raise RuntimeError('test command exited without a wait status')
    return result if result >= 0 else 128 - result


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
