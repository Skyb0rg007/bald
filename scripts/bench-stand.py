#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Interleaved linker standings harness (round-94 protocol).

- alternates linkers sample by sample so system drift cancels
- unique output path every run (nothing can null-link / reuse cache)
- disables Bald's cache child (unique cold outputs cannot benefit, and the
  child would otherwise overlap the next competitor and recreate cache files)
- production defaults (each linker's own fork trick counted)
- every output is executed and its exit code verified
- reports min / p25 / median / max

This remains a focused diagnostic harness. Competitive claims use the fixed,
artifact-checked scripts/bench-scorecard.py matrix.
"""
import os, subprocess, sys, statistics
import bench_rwargs as rwargs
import bench_exec
import bench_env

BENCH = "/home/user/reference/bench"
MOLDB = "/home/user/reference/mold/build"
BALD = os.environ.get("BALD", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "target/release/bald"))
WILD = os.environ.get(
    "WILD", "/home/user/reference/wild/target-bald-pgo/use/release/wild"
)
RELD = os.environ.get("RELD", "/home/user/reference/reld/target/release/reld")
MOLD = "/home/user/reference/mold/target-bald-pgo/use/mold"
OUTD = os.environ.get("OUTD", "/dev/shm/bstand")
MUSL = "/usr/lib/x86_64-linux-musl"

os.makedirs(OUTD, exist_ok=True)

objs = bench_env.matching_files

W1 = objs(f"{BENCH}/w1", "s*.o") + [f"{BENCH}/w1/main.o"]
W5 = [f"{BENCH}/cpp-dbg/start.cpp.o"] + objs(f"{BENCH}/cpp-dbg", "tu*.cpp.o")

# name -> (cwd, args, needs_entry_flag, verify)
#   verify: ("exit", code) run the output, expect code
#           ("version",)    run `<out> --version`, expect 0
WORKLOADS = {
    "musl": (BENCH, [f"{MUSL}/crt1.o", f"{BENCH}/musl/main.o", f"{MUSL}/libc.a"],
             False, ("exit", 42)),
    "w1":   (f"{BENCH}/w1", W1, True, ("exit", 17)),
    "w5":   (f"{BENCH}/cpp-dbg", W5, True, ("exit", 26)),
    "w6":   (MOLDB, [f"@{BENCH}/mold-link.rsp"], False, ("version",)),
    "w8":   (MOLDB, [f"@{BENCH}/mold-fs-link.rsp"], False, ("version",)),
    # W10: ripgrep's DEBUG link — the workload bald stands worst on. Captured
    # as a self-contained response file (all inputs copied under rgd/, because
    # rustc deletes the per-CGU objects the moment the link returns), so it
    # survives a cargo clean and needs no bash replay harness (round 114).
    "w10":  (BENCH, [f"@{BENCH}/rgd/link.rsp"], False, ("version",)),
}

LINKERS = {
    "bald": [BALD],
    "wild": [WILD],
    "reld": [RELD, "--engine=reld"],
    "mold": [MOLD],
}

# W9: a real Rust link (ripgrep), captured with wild's WILD_SAVE_BASE and
# replayed through each linker. Rust links look nothing like the synthetic
# corpus — most input arrives as rlib archive members, --gc-sections is on,
# and `extract`/`materialize` become 20% of the link instead of 5%. Round 104
# added it because bald's standing here (1.29x behind wild) is WORSE than on
# the mold self-link (1.15x), which the older workloads never showed.
RG_RUNWITH = f"{BENCH}/rg/run-with"


def run_rg(linker, tag):
    """W9 reconstructs the capture and execs the linker directly."""
    out = f"{OUTD}/rg.{linker}.{tag}"
    env = controlled_env()
    command = rwargs.argv(RG_RUNWITH, LINKERS[linker], out)
    ms, returncode, drained, _ = bench_exec.run(
        command, cwd=os.getcwd(), environment=env
    )
    ok = returncode == 0 and drained and subprocess.run(
        [out, "--version"], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, env=env).returncode == 0
    for f in (out, out + ".bald-cache"):
        try: os.unlink(f)
        except FileNotFoundError: pass
    return ms, ok


def controlled_env():
    env = bench_env.controlled_environment()
    env["BALD_CACHE"] = "0"
    return env


def run_one(linker, wl, tag):
    if wl == "rg":
        return run_rg(linker, tag)
    cwd, args, needs_entry, verify = WORKLOADS[wl]
    out = f"{OUTD}/{wl}.{linker}.{tag}"
    cmd = list(LINKERS[linker])
    if needs_entry and linker != "bald":
        cmd += ["-e", "_start"]
    # -o goes LAST: the W6/W8 response files carry their own `-o mold`, and the
    # last -o wins. (Putting ours first silently relinked mold's build tree.)
    cmd += args + ["-o", out]
    env = controlled_env()
    ms, returncode, drained, _ = bench_exec.run(
        cmd, cwd=cwd, environment=env
    )
    ok = returncode == 0 and drained
    if ok:
        if verify[0] == "exit":
            r = subprocess.run([out], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=env)
            ok = r.returncode == verify[1]
        else:
            r = subprocess.run([out, "--version"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=env)
            ok = r.returncode == 0
    for f in (out, out + ".bald-cache"):
        try: os.unlink(f)
        except FileNotFoundError: pass
    return ms, ok


def stats(v):
    v = sorted(v)
    n = len(v)
    return dict(min=v[0], p25=v[n // 4], med=statistics.median(v), max=v[-1])


def main():
    wls = sys.argv[1].split(",") if len(sys.argv) > 1 else ["musl", "w1", "w5", "w6", "w8", "w10", "rg"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 15
    linkers = sys.argv[3].split(",") if len(sys.argv) > 3 else list(LINKERS)

    for wl in wls:
        res = {l: [] for l in linkers}
        # warmup one round
        for l in linkers:
            _, ok = run_one(l, wl, "warm")
            if not ok:
                raise SystemExit(f"bench-stand: {l} {wl} warm-up failed")
        for i in range(n):
            order = linkers[i % len(linkers):] + linkers[:i % len(linkers)]
            for l in order:
                ms, ok = run_one(l, wl, f"{i}")
                if not ok:
                    raise SystemExit(
                        f"bench-stand: {l} {wl} sample {i} failed verification"
                    )
                res[l].append(ms)
        print(f"=== {wl}  (n={n}, interleaved, out={OUTD}) ===")
        base = None
        base_name = None
        for l in linkers:
            s = stats(res[l])
            if base is None:
                base = s
                base_name = l
                rel = ""
            else:
                rel = (f"   {l}/{base_name} {s['min']/base['min']:.2f}x min / "
                       f"{s['med']/base['med']:.2f}x med")
            print(f"  {l:5s} min {s['min']:8.2f}  p25 {s['p25']:8.2f}  med {s['med']:8.2f} "
                  f" max {s['max']:8.2f}{rel}")
        sys.stdout.flush()


main()
