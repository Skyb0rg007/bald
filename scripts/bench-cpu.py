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
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_env
import bench_exec
import bench_corpus
import bench_manifest

OUTD = "/dev/shm/bcpu"
LINKERS = bench_corpus.reference_linkers()
WORKLOADS = bench_corpus.workloads(bench_corpus.BENCH, bench_corpus.MOLD_BUILD)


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
    # The user/system split matters as much as the total: kernel time is page
    # faults, mmap/munmap and futex/yield, none of which an instruction count
    # shows.
    before = bench_manifest.cgroup_cpu_usec(cg)
    started = time.perf_counter()
    os.write(go_w, b"G")
    os.close(go_w)
    _, status = os.waitpid(pid, 0)
    wall = (time.perf_counter() - started) * 1000.0
    drained = bench_manifest.drain_cgroup(cg, timeout=10.0)
    completion = (time.perf_counter() - started) * 1000.0
    after = bench_manifest.cgroup_cpu_usec(cg)
    delta = tuple(max(0, end - start) for start, end in zip(before, after))
    return os.waitstatus_to_exitcode(status), wall, completion, drained, *delta


def run_one(cg, linker, wl, tag):
    cwd, args, needs_entry, expected = WORKLOADS[wl]
    out = f"{OUTD}/{wl}.{linker}.{tag}"
    bench_exec.remove_output(out)
    base, _, threads = linker.partition("@")
    cmd = list(LINKERS[base])
    if threads:
        # Wild spells it --thread-count; Bald and Reld accept --threads.
        option = "thread-count" if base == "wild" else "threads"
        cmd.append(f"--{option}={threads}")
    if needs_entry and base != "bald":
        cmd += ["-e", "_start"]
    cmd += args + ["-o", out]

    environment = bench_env.cold_link_environment()
    rc, wall, completion, drained, total, user, system = fork_exec(
        cmd, cwd, environment, cg
    )
    ok = rc == 0 and drained and bench_exec.verify_output(out, expected, environment)
    # The cgroup is drained before cleanup so forked teardown cannot overlap
    # the next arm.
    bench_exec.remove_output(out)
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
    cg = os.path.join(bench_manifest.current_cgroup(), "lnkcpu")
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
