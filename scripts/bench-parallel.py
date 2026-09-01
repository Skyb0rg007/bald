#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Concurrent links: makespan and total machine CPU under contention.

Every workload in this repo (W1/W5/W6/W7/W8/W10/musl/MID) is a *solo* link on
an idle box. Linkers do not run that way — they run under `make -j`, sharing
the machine with compile jobs and with each other. That blind spot has already
shaped decisions:

  * round 147 priced the `--build-id` digest (6-19% of the link's CPU) and the
    warm-relink cache (8-10%) as nearly *hidden*: work moved off the critical
    path, free on an idle box, "not free during a parallel build, which is
    where a linker actually runs". Named, never measured under contention.
  * round 163 measured thread PLACEMENT at 23% and declined to land it,
    because pinning to P-cores "makes bald a worse citizen under `make -j`".
    That was a judgement call with no instrument behind it.

This script is that instrument. It runs `jobs` links at once and reports the
two numbers a solo benchmark structurally cannot produce:

  makespan     wall from releasing every ready linker process together to the
               last original linker process exiting -- what a build waits for.
  total CPU    machine-seconds charged to the whole batch, split user/system,
               INCLUDING forked teardown and cache children (the cgroup keeps
               counting after the parent exits; see bench-cpu.py).

and the derived number that exposes a latency-for-CPU trade:

  CPU/link     compare the jobs=1 row against the jobs=N row. Work that is
               hidden when you own the machine shows up here as CPU/link that
               barely falls -- or rises -- while makespan/link balloons.

A jobs=1 reference row is always run for each arm, so every table carries its
own solo baseline and the comparison needs no separate invocation.

Usage: bench-parallel.py [workload] [jobs] [rounds] [arm,arm...] [compile-jobs]
       bench-parallel.py w5 8 7 default,pcore+t12 16

Arms are `+`-joined specs, interleaved round by round so drift cancels:
  default   policy as shipped
  tN        --threads=N
  pcore     pin to the performance cores (/sys/devices/cpu_core/cpus);
            on a non-hybrid host this is unavailable and the arm is skipped
e.g. `pcore+t12` is the round-163 candidate: P-cores only, 12 workers.

Every output is verified (trap 1: a failed link is fast and its timings look
plausible). CPU is sampled after the cgroup drains but before verification, so
the checks are not charged to the measurement.

BALD_CACHE is left at the production default so the asynchronous cache child
counts toward total machine cost -- that is one of the two hidden-CPU items
being priced. Set BALD_CACHE=0 to measure cold-link work alone.
"""
import glob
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
OUTD = "/dev/shm/bpar"

# (cwd, args, check) -- check is "version" (run with --version) or the exit
# code the linked program is expected to return. Same corpus as bench-ab.py.
WORKLOADS = {
    "w1": (f"{BENCH}/w1", sorted(glob.glob(f"{BENCH}/w1/s*.o")) + [f"{BENCH}/w1/main.o"], 17),
    "w5": (f"{BENCH}/cpp-dbg", [f"{BENCH}/cpp-dbg/start.cpp.o"]
           + sorted(glob.glob(f"{BENCH}/cpp-dbg/tu*.cpp.o")), 26),
    "w6": (MOLDB, [f"@{BENCH}/mold-link.rsp"], "version"),
    "w8": (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], "version"),
    "w10": (BENCH, [f"@{BENCH}/rgd/link.rsp"], "version"),
    "musl": (BENCH, ["/usr/lib/x86_64-linux-musl/crt1.o", f"{BENCH}/musl/main.o",
                     "/usr/lib/x86_64-linux-musl/libc.a"], 42),
}


def controlled_env():
    """Remove ambient linker/thread/jobserver policy from measured children."""
    cache = os.environ.get("BALD_CACHE")
    env = bench_env.controlled_environment()
    if cache is not None:
        env["BALD_CACHE"] = cache
    return env


def my_cgroup():
    """The cgroup v2 directory this process is in (see bench-cpu.py)."""
    with open("/proc/self/cgroup") as f:
        rel = f.read().strip().split("::")[1]
    return "/sys/fs/cgroup" + rel


def safe(name):
    """Flatten an arm into one cgroup directory component.

    A `bin=<path>` arm contains slashes; unsanitised, os.makedirs would
    turn them into nested cgroups and the leaf's parents would be left
    behind on cleanup.
    """
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in name)


def make_cgroup(parent, name):
    """A fresh empty child cgroup to charge one batch to.

    bench-cpu.py uses one shared child cgroup for every run and takes deltas
    around each link, which is correct for its sequential single-link
    measurements. A batch here holds N concurrent links plus their forked
    teardown and cache children, so a fresh cgroup per batch is easier to
    reason about: counters start at zero (no delta arithmetic), and the drain
    check has an unambiguous answer because nothing else was ever in it.

    Either way the cgroup must be a *child*. The scope the harness itself runs
    in holds the shell and the harness, so its `cgroup.procs` never empties
    and a drain check against it could not pass.

    `cpu.stat` is present in a v2 cgroup whether or not the cpu controller is
    enabled for the subtree, which matters here: this scope delegates only
    `memory` and `pids`, and enabling `+cpu` is refused because the scope
    already holds processes.
    """
    path = os.path.join(parent, name)
    os.makedirs(path, exist_ok=True)
    return path


def remove_cgroup(path):
    os.rmdir(path)


def cpu_usec(cg):
    """(total, user, system) CPU microseconds charged to the cgroup.

    The user/system split is the point: kernel time is page faults, mmap and
    futex/yield, none of which an instruction count can see -- and a cold link
    on this box spends more time in the kernel than in userspace.
    """
    vals = {}
    with open(os.path.join(cg, "cpu.stat")) as f:
        for line in f:
            k, _, v = line.partition(" ")
            if k in ("usage_usec", "user_usec", "system_usec"):
                vals[k] = int(v)
    return vals["usage_usec"], vals["user_usec"], vals["system_usec"]


def drain(cg, timeout=30.0):
    """Wait until the cgroup empties -- the forked teardown/cache children."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with open(os.path.join(cg, "cgroup.procs")) as f:
            if not f.read().strip():
                return True
        time.sleep(0.0005)
    return False


def pcore_cpus():
    """CPU list for the performance cores, or None on a uniform machine.

    Intel hybrid parts expose their two core classes as separate PMUs:
    cpu_core is the P-cores, cpu_atom the E-cores. One read, no topology walk
    -- the same shape pool.rs already uses. macOS answers this via
    hw.perflevel0.physicalcpu; Linux had no equivalent wired up, which is why
    the pool counts efficiency cores as full workers.
    """
    try:
        with open("/sys/devices/cpu_core/cpus") as f:
            return f.read().strip() or None
    except OSError:
        return None


def arm_spec(arm):
    """Parse an arm into (prefix, extra bald args, binary), or None if unusable."""
    prefix, extra, binary = [], [], BALD
    for part in arm.split("+"):
        if part == "default":
            continue
        if part == "pcore":
            cpus = pcore_cpus()
            if not cpus:
                return None
            prefix = ["taskset", "-c", cpus]
        elif part.startswith("bin="):
            # Comparing two binaries needs them interleaved, not run as two
            # separate invocations minutes apart.
            binary = part[4:]
            if not os.access(binary, os.X_OK):
                sys.exit(f"bench-parallel: {binary} is not executable")
        elif part.startswith("t") and part[1:].isdigit():
            extra.append(f"--threads={part[1:]}")
        else:
            sys.exit(f"bench-parallel: unknown arm component {part!r}")
    return prefix, extra, binary


def start_load(parent, k, tag):
    """Background compile jobs: the other half of a real `make -j`.

    Concurrent *links* only measure bald contending with itself. A build is
    mostly compile jobs, and the citizenship question round 163 declined on is
    specifically whether bald starves them. So the load runs in its own cgroup
    (kept out of the link CPU total) and its completed-TU count is sampled
    across the link window: if pinning bald to the P-cores steals from the
    compilers, their throughput drops here. A TU is ~31 ms, the same order as
    a link, so neither side is a rounding error against the other.
    """
    tag = safe(tag)
    cg = make_cgroup(parent, f"bparload-{os.getpid()}-{tag}")
    cdir = f"{OUTD}/cc-{tag}"
    os.makedirs(cdir, exist_ok=True)
    for f in glob.glob(f"{cdir}/*"):
        os.unlink(f)
    stop = f"{cdir}/STOP"

    def enter():
        with open(os.path.join(cg, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))

    # Cycle through the TUs so no worker recompiles one file hot in cache.
    script = (f'n=$1; while [ ! -e "{stop}" ]; do '
              f'f=$(printf "tu%03d.cpp" $((n % 300))); '
              f'c++ -c -g -std=c++17 "$f" -o /dev/null 2>/dev/null; '
              f'printf x >> "{cdir}/$1"; n=$((n + 7)); done')
    procs = [subprocess.Popen(["bash", "-c", script, "--", str(i)],
                              cwd=f"{BENCH}/cpp-dbg", preexec_fn=enter,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for i in range(k)]
    time.sleep(0.35)  # let the workers reach steady state before sampling
    return {"cg": cg, "dir": cdir, "stop": stop, "procs": procs}


def compiles_done(load):
    """TUs finished so far (one appended byte each, across all workers)."""
    return sum(os.path.getsize(f) for f in glob.glob(f"{load['dir']}/*")
               if not f.endswith("STOP"))


def stop_load(load):
    open(load["stop"], "w").close()
    for p in load["procs"]:
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
    drain(load["cg"])
    cpu = cpu_usec(load["cg"])[0] / 1000.0
    remove_cgroup(load["cg"])
    for f in glob.glob(f"{load['dir']}/*"):
        os.unlink(f)
    os.rmdir(load["dir"])
    return cpu


def verify(out, check, cwd, env):
    """Trap 1: a link that failed is fast, and its timings look plausible."""
    if not os.path.exists(out) or os.path.getsize(out) == 0:
        return False
    try:
        if check == "version":
            r = subprocess.run([out, "--version"], cwd=cwd, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=30, env=env)
            return r.returncode == 0
        r = subprocess.run([out], cwd=cwd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30, env=env)
        return r.returncode == check
    except (OSError, subprocess.SubprocessError):
        return False


def run_batch(parent, wl, arm, jobs, tag, load=None):
    """Launch a batch; return wall/CPU/validity plus in-window compile rate."""
    cwd, args, check = WORKLOADS[wl]
    spec = arm_spec(arm)
    if spec is None:
        return None
    cg = make_cgroup(parent, f"bpar-{os.getpid()}-{tag}-{safe(arm)}-{jobs}")
    prefix, extra, binary = spec
    env = controlled_env()
    outs = [f"{OUTD}/{wl}.{tag}.{i}" for i in range(jobs)]
    for o in outs:
        for f in (o, o + ".bald-cache"):
            try:
                os.unlink(f)
            except FileNotFoundError:
                pass

    # Fork each launcher and let it finish Python setup before the measured
    # boundary.  Releasing every child through a pipe at once both avoids
    # charging interpreter/preexec work to the cgroup CPU counter and removes
    # sequential Popen launch skew from the concurrent makespan.
    children = []
    null_fd = os.open(os.devnull, os.O_RDWR)
    try:
        for out in outs:
            ready_r, ready_w = os.pipe()
            go_r, go_w = os.pipe()
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(ready_r)
                    os.close(go_w)
                    with open(os.path.join(cg, "cgroup.procs"), "w") as f:
                        f.write(str(os.getpid()))
                    os.chdir(cwd)
                    os.dup2(null_fd, 1)
                    os.dup2(null_fd, 2)
                    os.write(ready_w, b"1")
                    if os.read(go_r, 1) != b"1":
                        os._exit(126)
                    os.execvpe(binary if not prefix else prefix[0],
                               prefix + [binary] + extra + args + ["-o", out], env)
                except BaseException:
                    os._exit(126)
            os.close(ready_w)
            os.close(go_r)
            children.append((pid, ready_r, go_w))

        if any(os.read(ready_r, 1) != b"1" for _, ready_r, _ in children):
            raise RuntimeError("a linker launcher failed before the ready barrier")
        baseline = cpu_usec(cg)
        compiles_before = compiles_done(load) if load else 0
        t0 = time.perf_counter()
        for _, _, go_w in children:
            os.write(go_w, b"1")
        rcs = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
               for pid, _, _ in children]
        makespan = (time.perf_counter() - t0) * 1000.0
        compiles_after = compiles_done(load) if load else 0
    finally:
        os.close(null_fd)
        for _, ready_r, go_w in children:
            os.close(ready_r)
            os.close(go_w)
    drained = drain(cg)
    final = cpu_usec(cg)
    tot, usr, sysd = (max(0, end - start)
                      for end, start in zip(final, baseline))

    ok = all(rc == 0 for rc in rcs) and drained
    if ok:
        ok = all(verify(o, check, cwd, env) for o in outs)
    # Only safe to unlink now: the cgroup is drained, so no surviving cache
    # child can recreate these files under the next measurement (trap 7).
    for o in outs:
        for f in (o, o + ".bald-cache"):
            try:
                os.unlink(f)
            except FileNotFoundError:
                pass
    remove_cgroup(cg)
    compile_rate = (
        (compiles_after - compiles_before) / (makespan / 1000.0)
        if load and makespan > 0
        else 0.0
    )
    return (
        makespan,
        tot / 1000.0,
        usr / 1000.0,
        sysd / 1000.0,
        ok,
        compile_rate,
    )


def main():
    wl = sys.argv[1] if len(sys.argv) > 1 else "w5"
    jobs = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 7
    arms = sys.argv[4].split(",") if len(sys.argv) > 4 else ["default", "pcore+t12"]
    cc = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    if wl not in WORKLOADS:
        sys.exit(f"bench-parallel: unknown workload {wl!r} "
                 f"(have {', '.join(sorted(WORKLOADS))})")
    os.makedirs(OUTD, exist_ok=True)
    parent = my_cgroup()

    arms = [a for a in arms if arm_spec(a) is not None] or sys.exit(
        "bench-parallel: no usable arms (pcore needs an Intel hybrid host)")
    # Each arm is measured at 1 job and at `jobs` jobs; the solo row is the
    # baseline that turns CPU/link into a statement about contention.
    cells = {(a, j): [] for a in arms for j in (1, jobs)}
    for r in range(rounds):
        # Rotate arm order every round so drift cannot favour one arm.
        for a in arms[r % len(arms):] + arms[:r % len(arms)]:
            for j in (1, jobs):
                # The compile load is started per batch and sampled only
                # across the link window, so its warm-up is never counted.
                load = start_load(parent, cc, f"r{r}-{a}-{j}") if cc else None
                res = run_batch(parent, wl, a, j, f"r{r}", load)
                if load:
                    stop_load(load)
                if res is None:
                    continue
                if not res[4]:
                    raise SystemExit(
                        f"bench-parallel: {wl} {a} jobs={j} round={r} "
                        "failed verification"
                    )
                cells[(a, j)].append(res)
                time.sleep(0.45)

    print(f"bench-parallel: {wl}, {jobs} concurrent, {rounds} rounds, "
          f"BALD_CACHE={os.environ.get('BALD_CACHE', 'default')}")
    print(f"bench-parallel: {BALD}")
    if cc:
        print(f"bench-parallel: {cc} background compile jobs "
              f"(cc/s = TUs finished per second during the link window; "
              f"higher means bald starved them less)")
    def label(a):  # keep bin=<long path> from breaking the columns
        return "+".join("bin:" + os.path.basename(x[4:]) if x.startswith("bin=") else x
                        for x in a.split("+"))[:21]

    print(f"{'arm':<22}{'jobs':>5}{'makespan':>11}{'ms/link':>9}"
          f"{'CPU tot':>10}{'user':>9}{'sys':>9}{'CPU/link':>10}"
          + (f"{'cc/s':>9}" if cc else ""))
    for a in arms:
        for j in (1, jobs):
            rows = cells[(a, j)]
            if not rows:
                print(f"{label(a):<22}{j:>5}{'  (no data)':>11}")
                continue
            # Min makespan, median CPU: minima are the stable wall statistic on
            # this box, while CPU is a work total and does not benefit from it.
            span = min(r[0] for r in rows)
            tot = statistics.median(r[1] for r in rows)
            usr = statistics.median(r[2] for r in rows)
            sysd = statistics.median(r[3] for r in rows)
            line = (f"{label(a):<22}{j:>5}{span:>10.2f}{span / j:>9.2f}"
                    f"{tot:>10.1f}{usr:>9.1f}{sysd:>9.1f}{tot / j:>10.1f}")
            if cc:
                line += f"{statistics.median(r[5] for r in rows):>9.1f}"
            print(line)


if __name__ == "__main__":
    main()
