#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Deterministic A/B of two bald binaries — usable on a BUSY box.

    scripts/bench-det.py <binary-A> <binary-B> w6,w8 [threads]

An A/A wall-clock test on this 14900K (P/E cores) is off by ~6%, so this
judges with valgrind, which load does not affect. Same-run repeatability on W8:

    Ir                    0.003%     branch mispredicts   0.0007%
    LL misses (DLmr/DLmw) 0.004%     page faults          ~1%
    D1 misses             ~2.4%      wall clock           ~6%

Small links are noisier (musl's Ir spans 0.31% across runs of one binary), so
arm A runs twice and the A/A' spread is the bar a delta must clear.

LL misses matter most: the write phase is ~47% of W8's CPU but ~14% of its
instructions, and LL misses are what it spends.

Caveats: valgrind's cache model has no prefetcher or SMT sharing (trust trends,
not cycles); it masks AVX-512 from CPUID, so dispatched paths may measure their
fallback; everything runs at --threads=1.
"""
import os, re, shutil, subprocess, sys, glob, statistics, tempfile

import bench_env
import bench_exec

BENCH = os.environ.get("BENCH", "/home/user/reference/bench")
W6_DIR = os.environ.get("BALD_W6_DIR", "/home/user/reference/bench/llvm-driver")
TMP = tempfile.mkdtemp(prefix="bald-det-")

WL = {
    "w6": (W6_DIR, [f"@{BENCH}/llvm-link.rsp"]),
    "w8": (W6_DIR, [f"@{BENCH}/llvm-gc-link.rsp"]),
    "w1": (f"{BENCH}/w1", sorted(glob.glob(f"{BENCH}/w1/s*.o")) + [f"{BENCH}/w1/main.o"]),
    "w5": (BENCH, None),  # response file built below
    "musl": (BENCH, ["/usr/lib/x86_64-linux-musl/crt1.o", f"{BENCH}/musl/main.o",
                     "/usr/lib/x86_64-linux-musl/libc.a"]),
}
EXPECTED = {"w6": "version", "w8": "version", "w1": 17, "w5": 26, "musl": 42}


def controlled_env(threads):
    environment = bench_env.cold_link_environment()
    environment["BALD_THREADS"] = str(threads)
    return environment


def verify_output(output, wl, environment):
    if not bench_exec.verify_output(output, EXPECTED[wl], environment):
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
    shutil.rmtree(out + ".bald-cache.d", ignore_errors=True)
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
        bench_exec.remove_output(out)
        env = controlled_env(threads)
        p = subprocess.run([binary, "--stats", "--no-fork"] + args + ["-o", out],
                           cwd=cwd, env=env, capture_output=True, text=True)
        if p.returncode != 0 or not os.path.isfile(out):
            sys.exit(f"bench-det: {wl} fault-count link FAILED under {binary}")
        verify_output(out, wl, env)
        vals.append(sum(int(m) for m in re.findall(r"(\d+) flt", p.stderr)))
    return statistics.median(vals)


# Floors are measured per session (A/A'), not hardcoded: a fixed W8-derived
# floor misreported musl noise (ASLR moving allocator padding) as regressions.
# MIN_FLOOR keeps identical A runs from making a tiny delta look meaningful.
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
