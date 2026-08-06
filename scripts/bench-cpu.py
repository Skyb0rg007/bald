#!/usr/bin/env python3
"""Total CPU time per link, including work the linker forks off.

Wall clock says who finishes first; it cannot say whether the loser is doing
more work or the same work with less parallelism. Those need opposite fixes,
so the distinction decides where to look.

`/usr/bin/time` cannot answer it here: bald, wild and mold all fork a child to
carry the teardown (munmap of the arenas and the output mapping) off the
critical path, and getrusage only accounts for children that were waited for.
Measured that way wild reports 0.00s of CPU for a 25 ms link.

So each link runs in its own cgroup. Descendants inherit it, the counter keeps
running after the parent exits, and cpu.stat's usage_usec is the true total.
The run is not complete until cgroup.procs drains — that is the forked
teardown still working.

Usage: bench-cpu.py <workload>[,<workload>...] [runs] [arm[,arm...]]

An arm is a linker name, optionally with a bald worker count: "bald",
"bald@24", "wild", "mold". Default arms are bald,wild,mold.

By default this includes Bald's asynchronous cache construction because the
question is total machine cost. Set BALD_CACHE=0 when comparing cold-link work
alone: unique output paths cannot reuse the cache.
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

BENCH = "/home/user/reference/bench"
MOLDB = "/home/user/reference/mold/build"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BALD = os.environ.get("BALD", f"{ROOT}/target/release/bald")
WILD = "/home/user/reference/wild/target/release/wild"
MOLD = f"{MOLDB}/mold"
MUSL = "/usr/lib/x86_64-linux-musl"
OUTD = "/dev/shm/bcpu"
LINKERS = {"bald": [BALD], "wild": [WILD], "mold": [MOLD]}


def objs(d, pat):
    import glob
    return sorted(glob.glob(os.path.join(d, pat)))


# Same definitions as bench-stand.py: (cwd, args, needs -e _start for non-bald)
WORKLOADS = {
    "musl": (BENCH, [f"{MUSL}/crt1.o", f"{BENCH}/musl/main.o", f"{MUSL}/libc.a"], False),
    "w1":   (f"{BENCH}/w1", objs(f"{BENCH}/w1", "s*.o") + [f"{BENCH}/w1/main.o"], True),
    "w5":   (f"{BENCH}/cpp-dbg",
             [f"{BENCH}/cpp-dbg/start.cpp.o"] + objs(f"{BENCH}/cpp-dbg", "tu*.cpp.o"), True),
    "w6":   (MOLDB, [f"@{BENCH}/mold-link.rsp"], False),
    "w8":   (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], False),
    "w10":  (BENCH, [f"@{BENCH}/rgd/link.rsp"], False),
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
    deadline = time.time() + timeout
    while time.time() < deadline:
        with open(os.path.join(cg, "cgroup.procs")) as f:
            if not f.read().strip():
                return True
        time.sleep(0.0005)
    return False


def run_one(cg, linker, wl, tag):
    cwd, args, needs_entry = WORKLOADS[wl]
    out = f"{OUTD}/{wl}.{linker}.{tag}"
    for f in (out, out + ".bald-cache"):
        try:
            os.unlink(f)
        except FileNotFoundError:
            pass
    base, _, threads = linker.partition("@")
    cmd = list(LINKERS[base])
    if threads:
        # wild spells it --thread-count; mold takes no such flag.
        cmd.append(f"--thread-count={threads}" if base == "wild" else f"--threads={threads}")
    if needs_entry and base != "bald":
        cmd += ["-e", "_start"]
    cmd += args + ["-o", out]

    # The child adds itself to the cgroup before exec, so every descendant it
    # forks is accounted too.
    def enter():
        with open(os.path.join(cg, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))

    b_tot, b_usr, b_sys = cpu_usec(cg)
    t0 = time.perf_counter()
    p = subprocess.run(cmd, cwd=cwd, preexec_fn=enter,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wall = (time.perf_counter() - t0) * 1000.0
    drained = drain(cg)
    a_tot, a_usr, a_sys = cpu_usec(cg)
    ok = p.returncode == 0 and drained
    # The cgroup is drained, so a forked cache child can no longer recreate
    # either file after cleanup (the wall harnesses instead disable it).
    for f in (out, out + ".bald-cache"):
        try:
            os.unlink(f)
        except FileNotFoundError:
            pass
    return (wall, (a_tot - b_tot) / 1000.0, (a_usr - b_usr) / 1000.0,
            (a_sys - b_sys) / 1000.0, ok)


def main():
    wls = sys.argv[1].split(",") if len(sys.argv) > 1 else ["musl", "w1", "w5", "w6", "w8", "w10"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 7
    arms = sys.argv[3].split(",") if len(sys.argv) > 3 else list(LINKERS)
    os.makedirs(OUTD, exist_ok=True)
    cg = os.path.join(my_cgroup(), "lnkcpu")
    os.makedirs(cg, exist_ok=True)

    for wl in wls:
        res = {l: [] for l in arms}
        for l in arms:
            run_one(cg, l, wl, "warm")
        for i in range(n):
            names = arms
            for l in names[i % len(names):] + names[:i % len(names)]:
                res[l].append(run_one(cg, l, wl, str(i)))
        print(f"=== {wl} (n={n}, interleaved, cgroup CPU accounting) ===")
        base_cpu = None
        for l in arms:
            ok = all(r[4] for r in res[l])
            mid = len(res[l]) // 2
            w = sorted(r[0] for r in res[l])[0]
            c = sorted(r[1] for r in res[l])[mid]
            u = sorted(r[2] for r in res[l])[mid]
            s_ = sorted(r[3] for r in res[l])[mid]
            rel = "" if base_cpu is None else f"  {c / base_cpu:5.2f}x bald cpu"
            if base_cpu is None:
                base_cpu = c
            print(f"  {l:8s} wall(min) {w:7.2f}  cpu {c:7.1f} = usr {u:7.1f} + sys {s_:6.1f}"
                  f"  ({100 * s_ / c:4.1f}% sys)  x{c / w:5.1f} cores{rel}"
                  + ("" if ok else "  [FAILED]"))
        sys.stdout.flush()


main()
