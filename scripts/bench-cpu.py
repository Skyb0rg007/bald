#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Total CPU time per link, including work the linker forks off.

Wall clock says who finishes first; it cannot say whether the loser is doing
more work or the same work with less parallelism. Those need opposite fixes,
so the distinction decides where to look.

`/usr/bin/time` cannot answer it here: bald, wild, reld and mold all fork a child to
carry the teardown (munmap of the arenas and the output mapping) off the
critical path, and getrusage only accounts for children that were waited for.
Measured that way wild reports 0.00s of CPU for a 25 ms link.

So each link runs in its own cgroup. Descendants inherit it, the counter keeps
running after the parent exits, and cpu.stat's usage_usec is the true total.
The run is not complete until cgroup.procs drains — that is the forked
teardown still working. Both caller-visible parent wall and full completion
wall are reported; average-core utilization uses completion wall so its
numerator and denominator cover the same interval.

Usage: bench-cpu.py <workload>[,<workload>...] [runs] [arm[,arm...]]

An arm is a linker name, optionally with a bald worker count: "bald",
"bald@24", "wild", "reld", "mold". Default arms are bald,wild,reld,mold.

Every arm is a cold full link: each sample has a fresh output and Bald's cache
is disabled. This keeps total CPU comparisons from charging Bald for building
incremental state that the other linkers cannot consume.
"""
import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_env

BENCH = "/home/user/reference/bench"
MOLDB = "/home/user/reference/mold/build"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.environ.get("BALD", f"{ROOT}/target/release/bald")
WILD = os.environ.get(
    "WILD", "/home/user/reference/wild/target-bald-pgo/use/release/wild"
)
RELD = os.environ.get("RELD", "/home/user/reference/reld/target/release/reld")
MOLD = "/home/user/reference/mold/target-bald-pgo/use/mold"
MUSL = "/usr/lib/x86_64-linux-musl"
OUTD = "/dev/shm/bcpu"
LINKERS = {
    "bald": [BALD],
    "wild": [WILD],
    "reld": [RELD, "--engine=reld"],
    "mold": [MOLD],
}


objs = bench_env.matching_files


# Same definitions as bench-stand.py: (cwd, args, needs -e _start for non-bald)
WORKLOADS = {
    "musl": (BENCH, [f"{MUSL}/crt1.o", f"{BENCH}/musl/main.o", f"{MUSL}/libc.a"], False, 42),
    "w1":   (f"{BENCH}/w1", objs(f"{BENCH}/w1", "s*.o") + [f"{BENCH}/w1/main.o"], True, 17),
    "w5":   (f"{BENCH}/cpp-dbg",
             [f"{BENCH}/cpp-dbg/start.cpp.o"] + objs(f"{BENCH}/cpp-dbg", "tu*.cpp.o"), True, 26),
    "w6":   (MOLDB, [f"@{BENCH}/mold-link.rsp"], False, "version"),
    "w8":   (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], False, "version"),
    "w10":  (BENCH, [f"@{BENCH}/rgd/link.rsp"], False, "version"),
}


def my_cgroup():
    """The cgroup v2 directory this process is in."""
    with open("/proc/self/cgroup") as f:
        rel = f.read().strip().split("::")[1]
    return "/sys/fs/cgroup" + rel


def cpu_usec(cg):
    """(total, user, system) CPU microseconds charged to the cgroup.

    The user/system split matters as much as the total: kernel time is page
    faults, mmap/munmap and futex/yield, none of which show up in an
    instruction count.
    """
    vals = {}
    with open(os.path.join(cg, "cpu.stat")) as f:
        for line in f:
            k, _, v = line.partition(" ")
            if k in ("usage_usec", "user_usec", "system_usec"):
                vals[k] = int(v)
    return vals["usage_usec"], vals["user_usec"], vals["system_usec"]


def drain(cg, timeout=10.0):
    """Wait until no process remains in the cgroup (the forked teardown)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with open(os.path.join(cg, "cgroup.procs")) as f:
            if not f.read().strip():
                return True
        time.sleep(0.0005)
    return False


def controlled_env():
    environment = bench_env.controlled_environment()
    environment["BALD_CACHE"] = "0"
    return environment


def fork_exec(cmd, cwd, env, cg):
    """Exec after a ready/go barrier; charge CPU from the same boundary as wall."""
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r)
            os.close(go_w)
            with open(os.path.join(cg, "cgroup.procs"), "w") as target:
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
            os.execvpe(cmd[0], cmd, env)
        except BaseException:
            os._exit(127)

    os.close(ready_w)
    os.close(go_r)
    ready = os.read(ready_r, 1)
    os.close(ready_r)
    if ready != b"R":
        os.close(go_w)
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status), 0.0, 0.0, False, 0, 0, 0
    before = cpu_usec(cg)
    started = time.perf_counter()
    os.write(go_w, b"G")
    os.close(go_w)
    _, status = os.waitpid(pid, 0)
    wall = (time.perf_counter() - started) * 1000.0
    drained = drain(cg)
    completion = (time.perf_counter() - started) * 1000.0
    after = cpu_usec(cg)
    delta = tuple(max(0, end - start) for start, end in zip(before, after))
    return os.waitstatus_to_exitcode(status), wall, completion, drained, *delta


def verify_output(out, expected, env):
    if not os.path.isfile(out) or os.path.getsize(out) == 0:
        return False
    command = [out, "--version"] if expected == "version" else [out]
    result = subprocess.run(
        command,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.returncode == (0 if expected == "version" else expected)


def run_one(cg, linker, wl, tag):
    cwd, args, needs_entry, expected = WORKLOADS[wl]
    out = f"{OUTD}/{wl}.{linker}.{tag}"
    for f in (out, out + ".bald-cache"):
        try:
            os.unlink(f)
        except FileNotFoundError:
            pass
    base, _, threads = linker.partition("@")
    cmd = list(LINKERS[base])
    if threads:
        # Wild spells it --thread-count; Bald and Reld accept --threads.
        option = "thread-count" if base == "wild" else "threads"
        cmd.append(f"--{option}={threads}")
    if needs_entry and base != "bald":
        cmd += ["-e", "_start"]
    cmd += args + ["-o", out]

    environment = controlled_env()
    rc, wall, completion, drained, total, user, system = fork_exec(
        cmd, cwd, environment, cg
    )
    ok = rc == 0 and drained and verify_output(out, expected, environment)
    # The cgroup is drained before cleanup so forked teardown cannot overlap
    # the next arm.
    for f in (out, out + ".bald-cache"):
        try:
            os.unlink(f)
        except FileNotFoundError:
            pass
    return (
        wall,
        completion,
        total / 1000.0,
        user / 1000.0,
        system / 1000.0,
        ok,
    )


def main():
    wls = sys.argv[1].split(",") if len(sys.argv) > 1 else ["musl", "w1", "w5", "w6", "w8", "w10"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 7
    arms = sys.argv[3].split(",") if len(sys.argv) > 3 else list(LINKERS)
    os.makedirs(OUTD, exist_ok=True)
    cg = os.path.join(my_cgroup(), "lnkcpu")
    os.makedirs(cg, exist_ok=True)
    with open(os.path.join(cg, "cgroup.procs")) as processes:
        occupied = processes.read().strip()
    if occupied:
        raise SystemExit(f"bench-cpu: measurement cgroup is not empty: {cg}")

    for wl in wls:
        res = {l: [] for l in arms}
        for l in arms:
            if not run_one(cg, l, wl, "warm")[5]:
                raise SystemExit(f"bench-cpu: {l} {wl} warm-up failed")
        for i in range(n):
            names = arms
            for l in names[i % len(names):] + names[:i % len(names)]:
                sample = run_one(cg, l, wl, str(i))
                if not sample[5]:
                    raise SystemExit(
                        f"bench-cpu: {l} {wl} sample {i} failed verification"
                    )
                res[l].append(sample)
        print(f"=== {wl} (n={n}, interleaved, cgroup CPU accounting) ===")
        base_cpu = None
        for l in arms:
            wall_min = min(r[0] for r in res[l])
            wall_med = statistics.median(r[0] for r in res[l])
            completion_med = statistics.median(r[1] for r in res[l])
            c = statistics.median(r[2] for r in res[l])
            u = statistics.median(r[3] for r in res[l])
            s_ = statistics.median(r[4] for r in res[l])
            # Both numerator and denominator now end after descendant drain.
            util = statistics.median(r[2] / r[1] for r in res[l])
            rel = "" if base_cpu is None else f"  {c / base_cpu:5.2f}x {arms[0]} cpu"
            if base_cpu is None:
                base_cpu = c
            print(f"  {l:8s} link-wall min/med {wall_min:7.2f}/{wall_med:7.2f}  "
                  f"complete med {completion_med:7.2f}  "
                  f"cpu med {c:7.1f}  usr {u:7.1f}  sys {s_:6.1f}"
                  f"  ({100 * s_ / max(c, 1e-9):4.1f}% sys)  "
                  f"x{util:5.1f} completion-window cores{rel}")
        sys.stdout.flush()


main()
