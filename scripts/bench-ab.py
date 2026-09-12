#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Paired A/B of two bald binaries over the benchmark corpus.

    scripts/bench-ab.py <binary-A> <binary-B> w6,w8 21 [threads]

Uses a seeded, balanced and printed A/B order, reports min / p10 /
median for each plus the geometric median of the paired ratio and its paired
bootstrap interval. Pairing reduces shared host drift, but these intervals
are conditional on the two saved executable files. They do not account for
persistent differences between byte-identical file copies. For sub-percent
acceptance decisions, use bald-bench confirm and its independent-copy blocks.
Every output is executed and its exit code checked, so a fast-but-broken
link fails loudly rather than winning the A/B.
The cache child is disabled: every output path is unique, so it cannot help
either arm and would otherwise overlap the following measurement.

Snapshot the binary you are comparing against BEFORE editing (the workflow
is: cp target/release/bald /tmp/base, change, rebuild with build-pgo.sh,
A/B against /tmp/base). Do not interpret an interval overlapping zero as
proof of no regression; declare a slowdown budget against a fixed baseline.
"""
import os, subprocess, sys, statistics, glob

import bench_exec
import bench_env
import bench_stats

BENCH = os.environ.get("BALD_BENCH_ROOT", "/home/user/reference/bench")
MOLDB = os.environ.get("BALD_MOLD_BUILD", "/home/user/reference/mold/build")
W10_RSP = os.environ.get("BALD_W10_RSP", f"{BENCH}/rgd/link.rsp")
OUTD = "/dev/shm/bab"
os.makedirs(OUTD, exist_ok=True)

WL = {
    "w6": (MOLDB, [f"@{BENCH}/mold-link.rsp"], "version"),
    "w8": (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], "version"),
    "w10": (BENCH, [f"@{W10_RSP}"], "version"),
    "w1": (f"{BENCH}/w1", sorted(glob.glob(f"{BENCH}/w1/s*.o")) + [f"{BENCH}/w1/main.o"], 17),
    "w5": (f"{BENCH}/cpp-dbg", [f"{BENCH}/cpp-dbg/start.cpp.o"] +
           sorted(glob.glob(f"{BENCH}/cpp-dbg/tu*.cpp.o")), 26),
    "w7": (f"{BENCH}/fs", [f"{BENCH}/fs/start.cpp.o"] +
           sorted(glob.glob(f"{BENCH}/fs/tu*.cpp.o")) + ["--gc-sections"], 26),
    "musl": (BENCH, ["/usr/lib/x86_64-linux-musl/crt1.o", f"{BENCH}/musl/main.o",
                     "/usr/lib/x86_64-linux-musl/libc.a"], 42),
    # Small and mid-size links: the worker-pool width turns between 61 and
    # 201 inputs, and W1 cannot show it (a prefix of its call chain does not
    # link at all — round 132). Each expects its own exit code, so a link
    # that silently fails cannot pose as a fast one.
    **{f"mid{n}": (f"{BENCH}/mid{n}",
                   [f"{BENCH}/mid{n}/s{i}.o" for i in range(n - 1)] + [f"{BENCH}/mid{n}/main.o"],
                   e)
       for n, e in ((9, 29), (61, 43), (201, 61))},
}

# Optional held-out applications. Keep their locations out of the repository:
# the captures are local, large, and intentionally not part of the training
# corpus, while these environment variables make the same A/B harness useful
# on any host that has them.
for name, cwd_var, rsp_var in (
    ("cmake", "BALD_CMAKE_BUILD", "BALD_CMAKE_RSP"),
    ("bat", "BALD_BAT_BUILD", "BALD_BAT_RSP"),
):
    cwd, rsp = os.environ.get(cwd_var), os.environ.get(rsp_var)
    if cwd and rsp:
        WL[name] = (cwd, [f"@{rsp}"], "version")


def run(binary, wl, tag, threads=None):
    cwd, args, expect = WL[wl]
    out = f"{OUTD}/{wl}.{tag}"
    env = bench_env.controlled_environment()
    env["BALD_CACHE"] = "0"
    if threads:
        env["RAYON_NUM_THREADS"] = str(threads)
    ms, returncode, drained, _ = bench_exec.run(
        [binary] + args + ["-o", out], cwd=cwd, environment=env
    )
    ok = returncode == 0 and drained
    if ok and expect == "version":
        ok = subprocess.run([out, "--version"], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode == 0
    elif ok and expect is not None:
        ok = subprocess.run([out], env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode == expect
    for f in (out, out + ".bald-cache"):
        try: os.unlink(f)
        except FileNotFoundError: pass
    return ms, ok


def main():
    a, b = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    if not os.access(a, os.X_OK) or not os.access(b, os.X_OK):
        raise SystemExit("bench-ab: both arms must be executable files")
    wls = sys.argv[3].split(",")
    n = int(sys.argv[4]) if len(sys.argv) > 4 else 25
    threads = int(sys.argv[5]) if len(sys.argv) > 5 else None
    for wl in wls:
        if not run(a, wl, "warm", threads)[1] or not run(b, wl, "warm", threads)[1]:
            raise SystemExit(f"bench-ab: {wl} warm-up failed")
        ra, rb = [], []
        pair_orders = bench_stats.balanced_pair_orders(n, f"bench-ab:{wl}:{threads}")
        for i, pair_order in enumerate(pair_orders):
            first = (a, ra, "a") if pair_order == "AB" else (b, rb, "b")
            second = (b, rb, "b") if pair_order == "AB" else (a, ra, "a")
            for binary, acc, tag in (first, second):
                ms, ok = run(binary, wl, f"{tag}{i}", threads)
                if not ok:
                    raise SystemExit(
                        f"bench-ab: {wl} {tag} sample {i} failed verification"
                    )
                acc.append(ms)
        paired, paired_low, paired_high = bench_stats.paired_ratio(
            ra, rb, f"bench-ab:{wl}:{threads}:B/A"
        )
        sa, sb = sorted(ra), sorted(rb)
        p10 = lambda v: v[max(0, len(v) // 10)]
        print(f"=== {wl} (n={n}{', t=' + str(threads) if threads else ''})")
        print(f"    pair order {','.join(pair_orders)}")
        print(f"    A {os.path.basename(a):16s} min {sa[0]:7.2f}  p10 {p10(sa):7.2f}  med {statistics.median(sa):7.2f}")
        print(f"    B {os.path.basename(b):16s} min {sb[0]:7.2f}  p10 {p10(sb):7.2f}  med {statistics.median(sb):7.2f}")
        print(f"    B/A  min {sb[0]/sa[0]:5.3f}   med {statistics.median(sb)/statistics.median(sa):5.3f}"
              f"   paired {paired:5.3f} [{paired_low:5.3f},{paired_high:5.3f}]")
        sys.stdout.flush()


main()
