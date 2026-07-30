#!/usr/bin/env python3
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
    env = dict(os.environ, BALD_CACHE="0", RAYON_NUM_THREADS=str(threads))
    r = subprocess.run(
        ["valgrind", "--tool=callgrind", "--cache-sim=yes", "--branch-sim=yes",
         f"--callgrind-out-file={cg}", binary, f"--threads={threads}", "--no-fork"]
        + args + ["-o", out],
        cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        sys.exit(f"bench-det: {wl} link FAILED under {binary}")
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
        env = dict(os.environ, BALD_CACHE="0", RAYON_NUM_THREADS=str(threads))
        p = subprocess.run([binary, "--stats", "--no-fork"] + args + ["-o", out],
                           cwd=cwd, env=env, capture_output=True, text=True)
        vals.append(sum(int(m) for m in re.findall(r"(\d+) flt", p.stderr)))
    return statistics.median(vals)


# Repeatability measured in round 161; a delta under its metric's floor is not
# a result. Wall clock's ~6% is why this script exists. Calibrate by running
# this script A-against-A: on W5 that returns Ir, LL and D1 bit-identical,
# faults +0.14%, and branch misses +0.44% — the indirect-mispredict term is
# the loose one, so its floor is set from that run rather than from W8's
# 0.0007% conditional-only figure.
FLOOR = {"Ir": 0.05, "D1m": 2.5, "LLm": 0.05, "Bcm": 1.0, "flt": 1.5}
LABEL = {"Ir": "instructions", "D1m": "D1 misses", "LLm": "LL misses",
         "Bcm": "branch misses", "flt": "page faults"}


def main():
    a, b = sys.argv[1], sys.argv[2]
    wls = sys.argv[3].split(",") if len(sys.argv) > 3 else ["w8"]
    threads = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    for wl in wls:
        va, vb = sim(a, wl, threads), sim(b, wl, threads)
        va["flt"], vb["flt"] = faults(a, wl, threads), faults(b, wl, threads)
        print(f"=== {wl} (t={threads})  A={os.path.basename(a)}  B={os.path.basename(b)}")
        for k in ("Ir", "LLm", "D1m", "Bcm", "flt"):
            x, y = va[k], vb[k]
            d = (y - x) * 100.0 / x if x else 0.0
            verdict = "" if abs(d) < FLOOR[k] else ("  <-- BETTER" if d < 0 else "  <-- WORSE")
            print(f"    {LABEL[k]:>14s}  {x:>14,}  {y:>14,}  {d:+7.3f}%"
                  f"  (floor {FLOOR[k]}%){verdict}")
        sys.stdout.flush()


main()
