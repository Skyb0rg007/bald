#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Hardware counters per link — the instrument the simulators cannot replace.

callgrind counts instructions but models no machine; cachegrind counts misses
against an idealised cache with **no hardware prefetcher**, so a streamed first
touch and a random dependent chase score identically (round 142 lost a build to
exactly that). Only the PMU can say whether a cycle retired or stalled.

Two things make this harder than `perf stat -- linker`:

1. **The fork.** bald, wild, reld and mold all fork a child to carry teardown off the
   critical path, and `perf stat` stops counting when the process it launched
   exits. So the link runs in a cgroup and perf is pointed at the cgroup
   (`-a -G`), which counts every descendant for as long as they live. The
   measurement window closes when `cgroup.procs` drains.
2. **The hybrid CPU.** On this i9-14900K perf splits every event across two
   PMUs — `cpu_core` (8 SMT P-cores) and `cpu_atom` (16 E-cores) — and a
   thread pool lands on both. Counters are reported per PMU and summed; the
   per-PMU IPC is worth reading on its own, since the two differ by ~2x.

Needs CAP_PERFMON on the perf binary (or perf_event_paranoid <= 0, since -a is
system-wide even when filtered to a cgroup):

    sudo setcap cap_perfmon+ep /usr/lib/linux-tools-<ver>/perf

Usage: bench-perf.py <workload>[,...] [runs] [arm[,arm...]]

Every arm is a cold full link with a fresh output and BALD_CACHE=0.
"""
import os
import re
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
OUTD = "/dev/shm/bperf"
LINKERS = {
    "bald": [BALD],
    "wild": [WILD],
    "reld": [RELD, "--engine=reld"],
    "mold": [MOLD],
}

PERF = os.environ.get("PERF") or next(
    (p for p in (
        "/usr/lib/linux-tools-6.8.0-136/perf",
        *sorted(__import__("glob").glob("/usr/lib/linux-tools-*/perf")),
    ) if os.path.exists(p)), "perf")

# Kept small enough to avoid multiplexing (the scaling column must read
# 100.00 or the counts are extrapolations, not measurements).
#
# The topdown events must be listed FLAT, not as a `{...}` group: grouping
# them returns EINVAL, because the kernel already handles them as an implicit
# group off the slots/metrics registers. Both PMUs are asked for their own
# set — bald runs most of its threads on the E-cores, so `cpu_atom` is the
# half that matters here, not `cpu_core`.
_TD = ("retiring", "fe-bound", "be-bound", "bad-spec")
PASSES = {
    "core": "cycles,instructions,LLC-load-misses,page-faults",
    # `cpu_core/slots/` MUST lead: perf regroups events per PMU, and Intel's
    # topdown metrics require slots as the group leader. Without it the whole
    # set fails with EINVAL and perf never runs the command at all — which
    # looks exactly like the link failing.
    "topdown": ",".join(["cpu_core/slots/"]
                        + [f"cpu_core/topdown-{k}/" for k in _TD]
                        + [f"cpu_atom/topdown-{k}/" for k in _TD]),
    # The L2 split of backend-bound. Its own pass: adding it to the set above
    # exceeds what the metrics register can carry in one group.
    "membound": "cpu_core/slots/,cpu_core/topdown-retiring/,"
                "cpu_core/topdown-be-bound/,cpu_core/topdown-mem-bound/",
}


objs = bench_env.matching_files


WORKLOADS = {
    "musl": (BENCH, [f"{MUSL}/crt1.o", f"{BENCH}/musl/main.o", f"{MUSL}/libc.a"], False, 42),
    "w1":   (f"{BENCH}/w1", objs(f"{BENCH}/w1", "s*.o") + [f"{BENCH}/w1/main.o"], True, 17),
    "w5":   (f"{BENCH}/cpp-dbg",
             [f"{BENCH}/cpp-dbg/start.cpp.o"] + objs(f"{BENCH}/cpp-dbg", "tu*.cpp.o"), True, 26),
    "w6":   (MOLDB, [f"@{BENCH}/mold-link.rsp"], False, "version"),
    "w8":   (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], False, "version"),
    "w10":  (BENCH, [f"@{BENCH}/rgd/link.rsp"], False, "version"),
}


def cgroups():
    """(absolute path, path relative to the cgroup mount) of the link cgroup."""
    with open("/proc/self/cgroup") as f:
        rel = f.read().strip().split("::")[1].lstrip("/")
    rel = os.path.join(rel, "lnkperf")
    return "/sys/fs/cgroup/" + rel, rel


def controlled_env():
    environment = bench_env.controlled_environment()
    environment["BALD_CACHE"] = "0"
    return environment


def verify_output(out, expected, env):
    if not os.path.isfile(out) or os.path.getsize(out) == 0:
        return False
    command = [out, "--version"] if expected == "version" else [out]
    completed = subprocess.run(
        command,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return completed.returncode == (0 if expected == "version" else expected)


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
        raise RuntimeError(
            f"linker launcher exited {os.waitstatus_to_exitcode(status)} before ready"
        )
    return pid, go_w


def run_one(cg, cgrel, linker, wl, tag, events):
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
        option = "thread-count" if base == "wild" else "threads"
        cmd.append(f"--{option}={threads}")
    if needs_entry and base != "bald":
        cmd += ["-e", "_start"]
    cmd += args + ["-o", out]

    environment = controlled_env()
    with open(os.path.join(cg, "cgroup.procs")) as processes:
        if processes.read().strip():
            raise RuntimeError(f"bench-perf: measurement cgroup is occupied: {cg}")
    pid, go_w = blocked_linker(cmd, cwd, environment, cg)
    ready_r, ready_w = os.pipe()
    monitor = (
        "import os,sys,time; p=sys.argv[1]; fd=int(sys.argv[2]); "
        "os.write(fd,b'R'); os.close(fd); d=time.monotonic()+120; "
        "exec(\"while open(p+'/cgroup.procs').read().strip():\\n"
        " if time.monotonic()>=d: raise SystemExit(124)\\n"
        " time.sleep(0.0005)\")"
    )
    p = subprocess.Popen(
        [PERF, "stat", "-a", "-e", events, "-G", cgrel, "-x,", "--",
         sys.executable, "-c", monitor, cg, str(ready_w)],
        cwd=cwd,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        pass_fds=(ready_w,),
    )
    os.close(ready_w)
    perf_ready = os.read(ready_r, 1)
    os.close(ready_r)
    if perf_ready != b"R":
        os.close(go_w)
        _, status = os.waitpid(pid, 0)
        _, stderr = p.communicate()
        raise RuntimeError(
            f"perf failed before ready; linker={os.waitstatus_to_exitcode(status)}\n{stderr}"
        )
    started = time.perf_counter()
    os.write(go_w, b"G")
    os.close(go_w)
    _, status = os.waitpid(pid, 0)
    wall = (time.perf_counter() - started) * 1000.0
    try:
        _, stderr = p.communicate(timeout=150)
    except subprocess.TimeoutExpired:
        p.kill()
        _, stderr = p.communicate()
    returncode = os.waitstatus_to_exitcode(status)
    v = parse(stderr)
    counters = any(not key.startswith("_") for key in v)
    ok = (
        returncode == 0
        and p.returncode == 0
        and counters
        and verify_output(out, expected, environment)
    )
    for path in (out, out + ".bald-cache"):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    v["_wall"] = wall
    return v, ok


def parse(text):
    """perf -x, rows: value,unit,event,cgroup,run_time,pct_enabled,..."""
    vals, scaled = {}, []
    for line in text.splitlines():
        f = line.split(",")
        if len(f) < 6 or not re.fullmatch(r"[0-9]+", f[0].strip()):
            continue
        ev, v = f[2], int(f[0])
        vals[ev] = vals.get(ev, 0) + v
        try:
            if float(f[5]) < 99.0:
                scaled.append(ev)
        except ValueError:
            pass
    vals["_multiplexed"] = scaled
    return vals


def total(v, name):
    return sum(x for k, x in v.items()
               if k.endswith("/" + name + "/") or k == name)


def med(rows, fn):
    xs = sorted(fn(r) for r in rows if r)
    return xs[len(xs) // 2] if xs else 0


def main():
    wls = sys.argv[1].split(",") if len(sys.argv) > 1 else ["w6", "w10"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 7
    arms = sys.argv[3].split(",") if len(sys.argv) > 3 else list(LINKERS)
    os.makedirs(OUTD, exist_ok=True)
    cg, cgrel = cgroups()
    os.makedirs(cg, exist_ok=True)
    passes = dict(PASSES)
    if not os.path.isdir("/sys/bus/event_source/devices/cpu_core"):
        print("bench-perf: hybrid cpu_core PMU unavailable; skipping topdown passes")
        passes = {"core": PASSES["core"]}

    for wl in wls:
        print(f"=== {wl} (n={n}, cgroup-scoped hardware counters) ===")
        for pas, events in passes.items():
            res = {a: [] for a in arms}
            for a in arms:
                _, ok = run_one(cg, cgrel, a, wl, "warm", events)
                if not ok:
                    raise SystemExit(f"bench-perf: {a} {wl} {pas} warm-up failed")
            for i in range(n):
                order = arms[i % len(arms):] + arms[:i % len(arms)]
                for a in order:
                    v, ok = run_one(cg, cgrel, a, wl, str(i), events)
                    if not ok:
                        raise SystemExit(
                            f"bench-perf: {a} {wl} {pas} sample {i} failed"
                        )
                    res[a].append(v)
            for a in arms:
                rows = res[a]
                if not rows:
                    print(f"  {a:5s} [no successful runs]")
                    continue
                mux = sorted({e for r in rows for e in r["_multiplexed"]})
                warn = f"  [MULTIPLEXED: {','.join(mux)}]" if mux else ""
                if pas == "membound":
                    ret = med(rows, lambda r: r.get("cpu_core/topdown-retiring/", 0))
                    be = med(rows, lambda r: r.get("cpu_core/topdown-be-bound/", 0))
                    mb = med(rows, lambda r: r.get("cpu_core/topdown-mem-bound/", 0))
                    sl = med(rows, lambda r: r.get("cpu_core/slots/", 0))
                    if sl:
                        print(f"  {a:5s} P-core backend {100*be/sl:5.1f}% of slots, "
                              f"of which memory-bound {100*mb/max(be,1):5.1f}%{warn}")
                elif pas == "core":
                    cyc = med(rows, lambda r: total(r, "cycles"))
                    ins = med(rows, lambda r: total(r, "instructions"))
                    llc = med(rows, lambda r: total(r, "LLC-load-misses"))
                    flt = med(rows, lambda r: total(r, "page-faults"))
                    pcyc = med(rows, lambda r: r.get("cpu_core/cycles/", 0))
                    pins = med(rows, lambda r: r.get("cpu_core/instructions/", 0))
                    acyc = med(rows, lambda r: r.get("cpu_atom/cycles/", 0))
                    ains = med(rows, lambda r: r.get("cpu_atom/instructions/", 0))
                    wall = min(r["_wall"] for r in rows)
                    # Direct linker-parent wall is diagnostic here; standings
                    # still come from the paired direct-exec wall harnesses.
                    print(f"  {a:5s} link-wall {wall:6.1f}ms  "
                          f"cyc {cyc/1e6:8.1f}M  ins {ins/1e6:8.1f}M  "
                          f"IPC {ins/max(cyc,1):4.2f} (P {pins/max(pcyc,1):4.2f} / "
                          f"E {ains/max(acyc,1):4.2f})  "
                          f"LLC-miss {llc/1e3:8.1f}k ({1000*llc/max(ins,1):5.2f}/kins)  "
                          f"faults {flt/1e3:6.1f}k{warn}")
                else:
                    for pmu in ("core", "atom"):
                        def g(k, pmu=pmu):
                            return med(rows, lambda r: r.get(f"cpu_{pmu}/topdown-{k}/", 0))
                        ret, fe, be, bs = g("retiring"), g("fe-bound"), g("be-bound"), g("bad-spec")
                        tot = ret + fe + be + bs
                        if tot == 0:
                            continue
                        extra = ""
                        if pmu == "core":
                            mb = med(rows, lambda r: r.get("cpu_core/topdown-mem-bound/", 0))
                            if mb:
                                extra = f"  (of which memory {100 * mb / tot:5.1f}%)"
                        label = "P-core" if pmu == "core" else "E-core"
                        print(f"  {a:5s} {label} slots: retiring {100*ret/tot:5.1f}%  "
                              f"backend {100*be/tot:5.1f}%{extra}  "
                              f"frontend {100*fe/tot:5.1f}%  bad-spec {100*bs/tot:5.1f}%{warn}")
            sys.stdout.flush()


main()
