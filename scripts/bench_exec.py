"""Direct-exec wall-clock boundary shared by benchmark harnesses."""

from __future__ import annotations

import glob
import json
import os
import select
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

def remove_output(out) -> None:
    """Remove a link output and any reuse cache Bald left beside it."""
    for path in (out, f"{out}.bald-cache", *glob.glob(glob.escape(f"{out}.bald-cache") + ".*")):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except IsADirectoryError:
            shutil.rmtree(path, ignore_errors=True)

def verify_output(out, expected, environment):
    """Execute a linked fixture after measurement and check its expected result."""
    if not os.path.isfile(out) or os.path.getsize(out) == 0:
        return False
    command = [out, "--version"] if expected == "version" else [out]
    result = subprocess.run(
        command, env=environment, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False,
    )
    return result.returncode == (0 if expected == "version" else expected)


def verified_run(command, output, expected, *, cwd, environment):
    """Measure a link, verify its output, and discard generated artifacts."""
    milliseconds, code, drained, _ = run(command, cwd=cwd, environment=environment)
    ok = code == 0 and drained and verify_output(output, expected, environment)
    remove_output(output)
    return milliseconds, ok


def darwin_process_group_exists(process_group: int) -> bool | None:
    """Resolve Darwin's occasional spurious EPERM from ``killpg(..., 0)``.

    A completed orphaned process group can briefly return EPERM even though
    the process table has no member for that PGID.  Only use this slower
    process-table check on that exceptional path; ``False`` is proof that the
    measured descendants are gone, while an unavailable/ambiguous result
    remains a hard drain failure.
    """
    try:
        completed = subprocess.run(
            ["/bin/ps", "-axo", "pgid="], capture_output=True, text=True
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    try:
        return any(int(value) == process_group for value in completed.stdout.split())
    except ValueError:
        return None

def linux_process_group_has_work(process_group: int) -> bool | None:
    """Ignore exited zombies when a container's init does not reap them.

    A zombie cannot execute or retain mappings/file descriptors. Unreadable
    process tables are not evidence of completion; retain the killpg fallback.
    """
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                # comm can contain spaces and parentheses; fields after its
                # final ')' start at state, ppid, pgrp.
                fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            except FileNotFoundError:
                continue  # Process exited during the snapshot.
            if int(fields[2]) == process_group and fields[0] not in ("Z", "X"):
                return True
    except (OSError, ValueError, IndexError):
        return None
    return False


def wait_for_process_group(process_group: int, timeout: float = 30.0) -> bool:
    """Wait for post-parent-exit descendants so samples cannot overlap."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.killpg(process_group, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            if sys.platform != "darwin":
                return False
            exists = darwin_process_group_exists(process_group)
            if exists is False:
                return True
            if exists is None:
                return False
        if sys.platform.startswith("linux"):
            if linux_process_group_has_work(process_group) is False:
                return True
        time.sleep(0.0005)
    return False


# Signal readiness on the first descriptor, wait for "G" on the second, then
# replace the shell with the command, closing both.
_LAUNCHER = """
cgroup=$1 ready=$2 go=$3
shift 3
if [ -n "$cgroup" ]; then
    printf '%s\\n' "$$" > "$cgroup/cgroup.procs" || exit 125
fi
eval "printf R >&$ready; exec $ready>&-"
eval "read -r signal <&$go; exec $go<&-"
[ "$signal" = G ] || exit 126
exec "$@"
"""

def launch(command, *, cwd, environment, stderr, ready_fd, go_fd,
           cgroup=None, process_group=None):
    """Prepare a small ready/go child without inheriting the driver's heap."""
    return subprocess.Popen(
        ["/bin/sh", "-c", _LAUNCHER, "launcher",
         "" if cgroup is None else str(cgroup), str(ready_fd), str(go_fd),
         *command],
        cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=stderr,
        pass_fds=(ready_fd, go_fd), process_group=process_group,
    )

def run(
    command: list[str],
    *,
    cwd: str | Path,
    environment: dict[str, str],
    timeout: float = 120.0,
    timings: dict[str, float] | None = None,
) -> tuple[float, int, bool, str]:
    """Return ``(wall_ms, exit_code, descendants_drained, stderr_tail)``.

    The child completes interpreter, cgroup-independent setup before a ready
    signal. Wall starts when it is released immediately before ``execve`` and
    stops when that original process exits. A regular file captures stderr so
    an orphaned teardown child cannot extend the interval by retaining a pipe.
    Descendants are drained after the clock stops and before this returns.
    If supplied, ``timings`` receives ``completion_ms`` through successful
    process-group drain and ``post_parent_ms`` since observed parent exit.
    These include reaping and drain polling (0.5 ms quantum), exclude launcher
    setup and stderr reading, and do not wait for all OS writeback. Failed or
    timed-out runs leave the mapping empty.
    """
    if timings is not None:
        timings.clear()
    # As in bench_env.controlled_environment: no relink slack unless asked.
    environment = {"BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL": "0", **environment}
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    with tempfile.TemporaryFile(mode="w+") as error_file:
        # The command starts from a small shell, not a fork of this process:
        # execve first tears down the image it replaces, inside the timed
        # interval, and a harness holding gigabytes made every link ~45 ms
        # slower. subprocess spawns the shell with vfork, copying no pages.
        try:
            child = launch(
                command, cwd=cwd, environment=environment, stderr=error_file,
                ready_fd=ready_w, go_fd=go_r, process_group=0,
            )
        except OSError as error:
            for fd in (ready_r, ready_w, go_r, go_w):
                os.close(fd)
            return 0.0, 127, False, f"launcher failed: {error}"
        pid = child.pid
        os.close(ready_w)
        os.close(go_r)
        ready = os.read(ready_r, 1)
        os.close(ready_r)
        if ready != b"R":
            os.close(go_w)
            _, status = os.waitpid(pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            return 0.0, child.returncode, False, "launcher failed"

        started = time.perf_counter_ns()
        os.write(go_w, b"G")
        os.close(go_w)
        reaped_status: int | None = None
        pidfd: int | None = None
        queue = None
        if hasattr(os, "pidfd_open"):
            pidfd = os.pidfd_open(pid)
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            finished = bool(poller.poll(round(timeout * 1000)))
        elif hasattr(select, "kqueue"):
            # Darwin's process-exit event avoids adding a polling quantum to
            # the short Mach-O links this helper is used to compare.
            queue = select.kqueue()
            event = select.kevent(
                pid,
                filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                fflags=select.KQ_NOTE_EXIT,
            )
            finished = bool(queue.control([event], 1, timeout))
        else:
            # Last-resort portable fallback. Poll waitpid without including
            # launcher setup or silently giving up timeout enforcement.
            deadline = time.monotonic() + timeout
            finished = False
            while time.monotonic() < deadline:
                waited, status = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    reaped_status = status
                    finished = True
                    break
                time.sleep(0.00025)
        # Stop when exit is observed, before reaping or timeout cleanup.
        elapsed_ms = (time.perf_counter_ns() - started) / 1e6
        if pidfd is not None:
            os.close(pidfd)
        if queue is not None:
            queue.close()
        if finished:
            if reaped_status is None:
                _, status = os.waitpid(pid, 0)
            else:
                status = reaped_status
        else:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        # Reaped above; keep Popen from tracking the pid.
        child.returncode = os.waitstatus_to_exitcode(status)
        drained = wait_for_process_group(pid)
        if timings is not None and finished and drained and child.returncode == 0:
            completion_ms = (time.perf_counter_ns() - started) / 1e6
            timings.update(completion_ms=completion_ms,
                           post_parent_ms=completion_ms - elapsed_ms)
        if not drained:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            wait_for_process_group(pid)
        error_file.seek(0)
        diagnostic = error_file.read()[-4096:]
    if not finished:
        diagnostic = f"timed out after {timeout}s; {diagnostic}"
    return elapsed_ms, os.waitstatus_to_exitcode(status), drained, diagnostic

def main() -> int:
    """Small shell bridge; argv after ``--`` is executed in the current cwd."""
    try:
        separator = sys.argv.index("--")
    except ValueError:
        raise SystemExit("usage: bench_exec.py [TIMEOUT] -- COMMAND [ARG ...]")
    timeout = float(sys.argv[1]) if separator == 2 else 120.0
    command = sys.argv[separator + 1:]
    if not command:
        raise SystemExit("bench_exec.py: missing command")
    wall_ms, returncode, drained, diagnostic = run(
        command,
        cwd=Path.cwd(),
        environment=dict(os.environ),
        timeout=timeout,
    )
    print(json.dumps({
        "wall_us": round(wall_ms * 1000),
        "returncode": returncode,
        "drained": drained,
        "diagnostic": diagnostic,
    }))
    return 0 if returncode == 0 and drained else 1


if __name__ == "__main__":
    raise SystemExit(main())


class LauncherError(RuntimeError):
    def __init__(self, exit_code):
        self.exit_code = exit_code
        super().__init__(f"linker launcher exited {exit_code} before ready")

def blocked_linker(command, cwd, environment, cgroup):
    """Fork a linker that joins its cgroup, signals ready, then waits."""
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            os.close(go_w)
            with open(os.path.join(cgroup, "cgroup.procs"), "w") as target:
                target.write(str(os.getpid()))
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, 1)
            os.dup2(devnull, 2)
            if devnull > 2:
                os.close(devnull)
            os.chdir(cwd)
            os.write(ready_w, b"R")
            os.close(ready_w)
            if os.read(go_r, 1) != b"G":
                os._exit(126)
            os.close(go_r)
            os.execvpe(command[0], command, environment)
        except BaseException:
            os._exit(127)
    os.close(ready_w)
    os.close(go_r)
    ready = os.read(ready_r, 1)
    os.close(ready_r)
    if ready != b"R":
        os.close(go_w)
        _, status = os.waitpid(pid, 0)
        raise LauncherError(os.waitstatus_to_exitcode(status))
    return pid, go_w
