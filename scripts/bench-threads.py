#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Sweep bald's worker count on a workload, interleaved.

Same protocol as bench-stand.py (unique output per run so nothing null-links,
every output executed, arms alternated sample by sample so drift cancels) but
the arms are thread counts of one binary rather than different linkers.
Bald's cache is disabled because these unique cold outputs cannot reuse it;
otherwise its forked child can outlive cleanup and contaminate the next arm.

Usage: bench-threads.py <workload>[,<workload>...] [runs] [n1,n2,...]
"""
import os
import sys
import statistics

import bench_corpus
import bench_exec
import bench_env

OUTD = "/dev/shm/bthr"
WORKLOADS = bench_corpus.workloads(bench_corpus.BENCH, bench_corpus.MOLD_BUILD)


def run_one(wl, threads, tag):
    cwd, args, _, expected = WORKLOADS[wl]
    out = f"{OUTD}/{wl}.{threads}.{tag}"
    bench_exec.remove_output(out)
    cmd = [bench_corpus.BALD]
    if threads:
        cmd.append(f"--threads={threads}")
    cmd += args + ["-o", out]
    env = bench_env.cold_link_environment()
    ms, returncode, drained, _ = bench_exec.run(
        cmd, cwd=cwd, environment=env
    )
    ok = returncode == 0 and drained and bench_exec.verify_output(out, expected, env)
    bench_exec.remove_output(out)
    return ms, ok


def main():
    wls = sys.argv[1].split(",") if len(sys.argv) > 1 else ["w6", "w8", "w10"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 15
    arms = [int(x) for x in sys.argv[3].split(",")] if len(sys.argv) > 3 else [0, 16, 24, 32]
    os.makedirs(OUTD, exist_ok=True)

    for wl in wls:
        res = {a: [] for a in arms}
        for a in arms:
            if not run_one(wl, a, "warm")[1]:
                raise SystemExit(f"bench-threads: {wl} threads={a} warm-up failed")
        for i in range(n):
            order = arms[i % len(arms):] + arms[:i % len(arms)]
            for a in order:
                ms, ok = run_one(wl, a, str(i))
                if not ok:
                    raise SystemExit(
                        f"bench-threads: {wl} threads={a} sample {i} failed verification"
                    )
                res[a].append(ms)
        print(f"=== {wl} (n={n}, interleaved, bald thread sweep) ===")
        base = None
        for a in arms:
            v = sorted(res[a])
            mn, med = v[0], statistics.median(v)
            label = "default" if a == 0 else f"{a} thr"
            rel = ""
            if base is None:
                base = (mn, med)
            else:
                rel = f"   {mn / base[0]:.3f}x min / {med / base[1]:.3f}x med"
            print(f"  {label:8s} min {mn:8.2f}  p25 {v[len(v) // 4]:8.2f}  med {med:8.2f}"
                  f"{rel}")
        sys.stdout.flush()


main()
