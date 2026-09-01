#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Deterministic A/B of two bald binaries — usable on a BUSY box.

    scripts/bench-det.py <binary-A> <binary-B> w6,w8 [threads]

Round 161 measured this box's wall-clock floor with an A/A test (the same
binary as both arms, where every ratio must be 1.000): `bench-ab.py` came
back 1.061 / 0.961 on W8 / W6. Nothing below ~6% can be judged by wall clock
here, pinned or not — this is a 14900K, and which of its P-cores (5.7 GHz)
or E-cores (4.4 GHz) a worker lands on is the scheduler's business, not ours.

So judge with instruments that do not care what else is running. Simulation
under valgrind is unaffected by load by construction, and the same-run
repeatability measured in round 161 is:

    Ir                    0.003%     branch mispredicts   0.0007%
    LL misses (DLmr/DLmw) 0.004%     page faults          ~1%
    D1 misses             ~2.4%      wall clock           ~6%

Those figures are W8's. They do NOT transfer to small links: musl's Ir spans
0.31% across five runs of the SAME binary, because fixed effects (ASLR moving
the bump allocator's alignment padding) are a far larger fraction of a 5.7M
run than of a 592M one. So the floor is measured, not assumed — arm A runs
twice and the A/A' spread for that workload, in that session, is the bar a
delta has to clear.

LL misses are the point. Ir cannot see the write phase — ~47% of W8's CPU but
~14% of its instructions, because it is fault- and memory-bound — and LL
misses are exactly what that phase spends. A change worth 1% of LL misses is
resolvable here; a change worth 1% of wall time is not.

Caveats, so nobody reads more into this than it holds:
  - valgrind's cache model is a simple 2-level LRU with no prefetcher and no
    SMT sharing. TRENDS are meaningful, absolute cycle predictions are not.
  - AVX-512 is masked from CPUID under valgrind (round 44), so a
    feature-dispatched path may measure its fallback. Irrelevant on this host,
    which has no AVX-512, but not on the box rounds 44-45 used.
  - Everything runs at --threads=1: contention and wake-ups are invisible
    here, and remain wall clock's business.
"""
import os, re, subprocess, sys, glob, statistics, tempfile

import bench_env

BENCH = os.environ.get("BENCH", "/home/user/reference/bench")
MOLDB = os.environ.get("MOLD_BUILD", "/home/user/reference/mold/build")
TMP = tempfile.mkdtemp(prefix="bald-det-")

WL = {
    "w6": (MOLDB, [f"@{BENCH}/mold-link.rsp"]),
    "w8": (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"]),
    "w1": (f"{BENCH}/w1", sorted(glob.glob(f"{BENCH}/w1/s*.o")) + [f"{BENCH}/w1/main.o"]),
    "w5": (BENCH, None),  # response file built below
    "musl": (BENCH, ["/usr/lib/x86_64-linux-musl/crt1.o", f"{BENCH}/musl/main.o",
                     "/usr/lib/x86_64-linux-musl/libc.a"]),
}
EXPECTED = {"w6": "version", "w8": "version", "w1": 17, "w5": 26, "musl": 42}


def controlled_env(threads):
    environment = bench_env.controlled_environment()
    environment.update(BALD_CACHE="0", RAYON_NUM_THREADS=str(threads))
    return environment


def verify_output(output, wl, environment):
    expected = EXPECTED[wl]
    command = [output, "--version"] if expected == "version" else [output]
    completed = subprocess.run(
        command,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode != (0 if expected == "version" else expected):
        sys.exit(f"bench-det: {wl} produced an invalid executable")


def w5_args():
    rsp = os.path.join(TMP, "w5.rsp")
    with open(rsp, "w") as f:
        for o in sorted(glob.glob(f"{BENCH}/cpp-dbg/*.o")):
            f.write(os.path.relpath(o, BENCH) + "\n")
    return [f"@{rsp}"]


def sim(binary, wl, threads):
    """Ir / D1 / LL / branch-miss vector under callgrind's cache+branch model."""
    cwd, args = WL[wl]
    args = w5_args() if wl == "w5" else args
    out, cg = os.path.join(TMP, "o"), os.path.join(TMP, f"cg.{wl}")
    for f in (out, out + ".bald-cache", cg):
        if os.path.exists(f):
            os.unlink(f)
    env = controlled_env(threads)
    r = subprocess.run(
        ["valgrind", "--tool=callgrind", "--cache-sim=yes", "--branch-sim=yes",
         f"--callgrind-out-file={cg}", binary, f"--threads={threads}", "--no-fork"]
        + args + ["-o", out],
        cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        sys.exit(f"bench-det: {wl} link FAILED under {binary}")
    verify_output(out, wl, env)
    # Parse the event NAMES rather than assuming the column order.
    events, summary = None, None
    with open(cg) as f:
        for line in f:
            if line.startswith("events:"):
                events = line.split()[1:]
            elif line.startswith("summary:"):
                summary = [int(x) for x in line.split()[1:]]
                break
    v = dict(zip(events, summary))
    return {
        "Ir": v["Ir"],
        "D1m": v["D1mr"] + v["D1mw"],
        "LLm": v["DLmr"] + v["DLmw"],
        "Bcm": v["Bcm"] + v["Bim"],
    }


def faults(binary, wl, threads):
    """Median total page faults over 3 runs (~1% repeatable; the write phase's
    real currency, and the one thing simulation does not model)."""
    cwd, args = WL[wl]
    args = w5_args() if wl == "w5" else args
    out = os.path.join(TMP, "of")
    vals = []
    for _ in range(3):
        for f in (out, out + ".bald-cache"):
            if os.path.exists(f):
                os.unlink(f)
        env = controlled_env(threads)
        p = subprocess.run([binary, "--stats", "--no-fork"] + args + ["-o", out],
                           cwd=cwd, env=env, capture_output=True, text=True)
        if p.returncode != 0 or not os.path.isfile(out):
            sys.exit(f"bench-det: {wl} fault-count link FAILED under {binary}")
        verify_output(out, wl, env)
        vals.append(sum(int(m) for m in re.findall(r"(\d+) flt", p.stderr)))
    return statistics.median(vals)


# Floors are NOT hardcoded, because a hardcoded one was wrong. Round 161 set
# Ir's floor at 0.05% from W8 (which repeats to 0.003%) and then reported a
# musl change as WORSE at +0.235% — but the same binary run five times on musl
# spans 0.31%, so the "regression" was noise. Small links carry fixed effects
# (ASLR moving the bump allocator's alignment padding, chiefly) that are a
# larger fraction of a 5.7M-instruction run than of a 592M one.
#
# So measure the floor instead of assuming it: arm A runs TWICE, and the A/A'
# spread is that workload's empirical noise for this run. A delta only counts
# when it clears the floor the very same session just measured. MIN_FLOOR is a
# backstop for the metrics that really are bit-exact, so a lucky pair of
# identical A runs cannot make a 0.001% delta look meaningful.
MIN_FLOOR = {"Ir": 0.02, "D1m": 0.5, "LLm": 0.02, "Bcm": 0.5, "flt": 0.5}
LABEL = {"Ir": "instructions", "D1m": "D1 misses", "LLm": "LL misses",
         "Bcm": "branch misses", "flt": "page faults"}


def main():
    a, b = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    if not os.access(a, os.X_OK) or not os.access(b, os.X_OK):
        raise SystemExit("bench-det: both arms must be executable files")
    wls = sys.argv[3].split(",") if len(sys.argv) > 3 else ["w8"]
    threads = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    for wl in wls:
        # A twice: the second run measures this workload's own noise floor.
        va, va2 = sim(a, wl, threads), sim(a, wl, threads)
        vb = sim(b, wl, threads)
        va["flt"], va2["flt"] = faults(a, wl, threads), faults(a, wl, threads)
        vb["flt"] = faults(b, wl, threads)
        print(f"=== {wl} (t={threads})  A={os.path.basename(a)}  B={os.path.basename(b)}")
        for k in ("Ir", "LLm", "D1m", "Bcm", "flt"):
            x, y = va[k], vb[k]
            noise = abs(va2[k] - x) * 100.0 / x if x else 0.0
            floor = max(noise, MIN_FLOOR[k])
            d = (y - x) * 100.0 / x if x else 0.0
            verdict = "" if abs(d) < floor else ("  <-- BETTER" if d < 0 else "  <-- WORSE")
            print(f"    {LABEL[k]:>14s}  {x:>14,}  {y:>14,}  {d:+7.3f}%"
                  f"  (A/A floor {floor:.3f}%){verdict}")
        sys.stdout.flush()


main()
