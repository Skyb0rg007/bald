#!/usr/bin/env python3
"""Interleaved standings for a captured run-with link, execing the linker
DIRECTLY (no bash): the capture script costs 4.53 ms per sample, identical
for every linker, which compresses the very ratios it is used to measure."""
import os, sys, time, statistics, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_rwargs as rwargs
RW = sys.argv[1]; N = int(sys.argv[2]) if len(sys.argv) > 2 else 15
OUTD = "/dev/shm/rwd"; os.makedirs(OUTD, exist_ok=True)
BALD = os.environ.get("BALD", os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "target/release/bald"))
L = {"bald": [BALD],
     "wild": ["/home/user/reference/wild/target/release/wild"],
     "mold": ["/home/user/reference/mold/build/mold"]}
names = list(L)
def run(n, tag):
    out = f"{OUTD}/o.{n}.{tag}"
    argv = rwargs.argv(RW, L[n], out)
    t0 = time.perf_counter()
    p = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ms = (time.perf_counter() - t0) * 1000
    ok = p.returncode == 0 and subprocess.run([out, "--version"], stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL).returncode == 0
    for f in (out, out + ".bald-cache"):
        try: os.unlink(f)
        except FileNotFoundError: pass
    return ms, ok
res = {n: [] for n in names}; bad = {n: 0 for n in names}
for n in names: run(n, "warm")
for i in range(N):
    for n in names[i % len(names):] + names[:i % len(names)]:
        ms, ok = run(n, str(i)); res[n].append(ms); bad[n] += 0 if ok else 1
print(f"=== {os.path.basename(os.path.dirname(RW))} (n={N}, interleaved, direct exec) ===")
base = None
for n in names:
    v = sorted(res[n]); mn = v[0]
    rel = "" if base is None else f"   bald {mn/base:.2f}x min"
    if base is None: base = mn
    print(f"  {n:5s} min {mn:8.2f}  p25 {v[len(v)//4]:8.2f}  med {statistics.median(v):8.2f}{rel}"
          + ("" if bad[n] == 0 else f"  [{bad[n]} BAD]"))
