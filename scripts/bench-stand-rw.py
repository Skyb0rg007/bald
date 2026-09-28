#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Interleaved standings for a captured run-with link, execing the linker
DIRECTLY (no bash): the capture script costs 4.53 ms per sample, identical
for every linker, which compresses the very ratios it is used to measure."""
import os, sys, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_rwargs as rwargs
import bench_exec
import bench_env
import bench_corpus
RW = sys.argv[1]; N = int(sys.argv[2]) if len(sys.argv) > 2 else 15
OUTD = os.environ.get("OUTD", "/dev/shm/rwd"); os.makedirs(OUTD, exist_ok=True)
L = bench_corpus.reference_linkers(os.environ.get("MOLD", bench_corpus.MOLD))
names = list(L)


def run(n, tag):
    out = f"{OUTD}/o.{n}.{tag}"
    argv = rwargs.argv(RW, L[n], out)
    environment = bench_env.cold_link_environment()
    ms, returncode, drained, _ = bench_exec.run(
        argv,
        cwd=os.getcwd(),
        environment=environment,
    )
    ok = (returncode == 0 and drained
          and bench_exec.verify_output(out, "version", environment))
    bench_exec.remove_output(out)
    return ms, ok
res = {n: [] for n in names}
for n in names:
    _, ok = run(n, "warm")
    if not ok:
        raise SystemExit(f"bench-stand-rw: {n} warm-up failed")
for i in range(N):
    for n in names[i % len(names):] + names[:i % len(names)]:
        ms, ok = run(n, str(i))
        if not ok:
            raise SystemExit(f"bench-stand-rw: {n} sample {i} failed verification")
        res[n].append(ms)
print(f"=== {os.path.basename(os.path.dirname(RW))} (n={N}, interleaved, direct exec) ===")
base = None
for n in names:
    v = sorted(res[n]); mn = v[0]
    rel = "" if base is None else f"   bald {mn/base:.2f}x min"
    if base is None: base = mn
    print(f"  {n:5s} min {mn:8.2f}  p25 {v[len(v)//4]:8.2f}  med {statistics.median(v):8.2f}{rel}")
