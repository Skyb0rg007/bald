#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Mach-O link benchmark for macOS: bald vs ld64.lld vs Apple ld (ld-prime).

BENCHMARKS.md has carried the note "a Mach-O benchmark is worth adding once a
comparable macOS toolchain is available here" since the ELF standings were
first written. This is that benchmark. It deliberately repeats the rules the
ELF rounds paid for:

  * exec each linker DIRECTLY. A bash `run-with` wrapper adds a fixed ~4.5 ms
    to every sample, which pulls every ratio toward 1 (round 114).
  * verify the link WORKED before believing a number. A failed link is fast
    and its timings look entirely plausible (round 132). Every linker's
    output from every sample is executed and must return the workload's known
    exit code.
  * rotate arm order every round so machine drift does not favor the linker
    measured first or last.
  * report best-of-N and median. Best-of-N is the low-noise estimator; the
    median says whether the best was a fluke.
  * name the regime. These are many-input links, which is bald's design
    target, not a claim about every link shape.

Unlike the ELF harness this does NOT compare byte-identical outputs: the
three linkers make different (all legal) layout choices, so only behaviour
is comparable.

Usage:
    scripts/bench-macho.py [--n 500] [--runs 11] [--corpus DIR] [--bald PATH] [--keep]
"""

import argparse
import hashlib
import os
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bench_env
import bench_exec


def controlled_env(overrides=None) -> dict:
    """Give every linker the same allocator/thread/dynamic-loader policy."""
    environment = bench_env.controlled_environment()
    if overrides:
        environment.update(overrides)
    return environment


def expected_exit(n: int) -> int:
    """What the linked chain must return: step0(1) accumulates one `val` per
    object, so the result is (1 + n) & 63 — a function of the corpus size, not
    a constant. Getting this wrong is the same class of error the exit-code
    check exists to catch, so it is derived rather than hardcoded."""
    return (1 + n) & 63


def sdk_path() -> str:
    return subprocess.run(
        ["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=True
    ).stdout.strip()


def sdk_version() -> str:
    return subprocess.run(
        ["xcrun", "--show-sdk-version"], capture_output=True, text=True, check=True
    ).stdout.strip()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def build_corpus(d: Path, n: int, clang: str) -> None:
    """A chain of n objects that call each other, plus data and rodata.

    The chain matters: it makes every object genuinely reachable, so no
    linker can win by dropping work, and main returns a value derived from
    the whole chain — a link that silently lost an object cannot produce it.
    """
    if (d / f"s{n - 1}.o").exists():
        return
    d.mkdir(parents=True, exist_ok=True)
    print(f"==> generating {n} arm64 Mach-O objects in {d}")
    for i in range(n):
        nxt = i + 1
        decl = f"extern int step{nxt}(int);" if nxt < n else ""
        body = f"return step{nxt}(x + val{i});" if nxt < n else f"return x + val{i};"
        (d / f"s{i}.c").write_text(
            f"{decl}\n"
            f"int val{i} = 1;\n"
            f"static int h{i}(int x){{ int r=x; for(int j=0;j<10;j++) r=r*31+j; return r; }}\n"
            f"int step{i}(int x){{ {body} }}\n"
            f'const char msg{i}[] = "padding string for rodata content in object {i}";\n'
        )
    (d / "main.c").write_text(
        "extern int step0(int);\nint main(void){ return step0(1) & 63; }\n"
    )
    srcs = sorted(str(p.name) for p in d.glob("*.c"))
    subprocess.run(
        ["xargs", "-P", str(os.cpu_count() or 4), "-n", "16",
         clang, "-target", "arm64-apple-macos11", "-c", "-O1"],
        input="\n".join(srcs), text=True, cwd=d, check=True,
    )


def linkers(sdk: str, sdk_ver: str, objs: list, out_stem: Path,
            apple_ld: str, bald: Path) -> dict:
    """argv per linker. Each gets the minimal set it needs for the same job.

    The flag sets differ because the drivers differ (bald infers the arch and
    platform from the inputs; ld64 and lld want them spelled out). The WORK
    is the same: same objects, same libSystem, same kind of output.
    """
    libdir = f"{sdk}/usr/lib"
    common_ld64 = ["-syslibroot", sdk, "-arch", "arm64",
                   "-platform_version", "macos", "11.0", sdk_ver]
    return {
        "bald": [str(bald), "-o", f"{out_stem}.bald",
                 *objs, "-lSystem", "-L", libdir],
        "bald --no-fork": [str(bald), "--no-fork",
                           "-o", f"{out_stem}.baldnf", *objs, "-lSystem", "-L", libdir],
        "ld64.lld": ["ld64.lld", "-o", f"{out_stem}.lld", *objs,
                     "-lSystem", "-L", libdir, *common_ld64],
        "ld (Apple)": [apple_ld, "-o", f"{out_stem}.ld", *objs,
                       "-lSystem", "-L", libdir, *common_ld64],
    }


def verify(name: str, argv: list, out: str, want: int) -> None:
    """Link once, then RUN the result. Timing a broken link is the trap."""
    environment = controlled_env()
    r = subprocess.run(argv, capture_output=True, text=True, env=environment)
    if r.returncode != 0:
        raise SystemExit(f"{name}: link failed\n{r.stderr[:2000]}")
    if not os.path.exists(out):
        raise SystemExit(f"{name}: link reported success but wrote no {out}")
    os.chmod(out, 0o755)
    e = subprocess.run([out], capture_output=True, env=environment).returncode
    if e != want:
        raise SystemExit(f"{name}: output ran with exit {e}, expected {want}")
    print(f"    {name:<15} links, runs, exit={e}, {os.path.getsize(out):,} bytes")


def warm(argv: list, output: Path, want: int, environment: dict) -> None:
    """Warm input pages and reject a broken arm before measurement."""
    completed = subprocess.run(argv, capture_output=True, env=environment)
    if completed.returncode != 0:
        raise SystemExit(f"timing warm-up failed: {argv[0]}")
    if subprocess.run(
        [str(output)], capture_output=True, env=environment
    ).returncode != want:
        raise SystemExit(f"timing warm-up produced an invalid output: {argv[0]}")


def sample(argv: list, output: Path, want: int, environment: dict,
           *, fresh: bool) -> float:
    """Measure one direct exec and behaviorally validate it outside the clock."""
    if fresh:
        output.unlink(missing_ok=True)
    elapsed, returncode, drained, diagnostic = bench_exec.run(
        argv, cwd=Path.cwd(), environment=environment, timeout=120.0
    )
    if returncode != 0 or not drained:
        raise SystemExit(
            f"timed link failed: {argv[0]} "
            f"(exit={returncode}, descendants_drained={drained})\n{diagnostic}"
        )
    if subprocess.run(
        [str(output)], capture_output=True, env=environment
    ).returncode != want:
        raise SystemExit(f"timed link produced an invalid output: {argv[0]}")
    return elapsed


def bench(argv: list, runs: int, output: Path, want: int, env=None,
          *, fresh: bool) -> list:  # env: Optional[dict], 3.9-compatible
    """Time one arm when there is no competing arm to interleave.

    `env` is not optional decoration for bald: this loop re-runs the SAME
    command to the SAME output with the SAME inputs, which is precisely the
    condition bald's null-link fast path exists to detect. Without
    BALD_CACHE=0 the warm-up run populates `<output>.bald-cache` and every
    timed run afterwards is a cache hit doing no linking at all — 3.5 ms
    against a real cold link's 17.1 ms on the 2000-object corpus, while
    ld64.lld and ld, which have no such cache, do full work every time. The
    resulting "9.7x" was comparing a cache lookup against two linkers. Cold
    links here mean cache off, as they do in perf-gate.sh.
    """
    e = controlled_env(env)
    warm(argv, output, want, e)
    return [sample(argv, output, want, e, fresh=fresh) for _ in range(runs)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=500, help="objects in the corpus")
    ap.add_argument("--runs", type=int, default=11)
    ap.add_argument("--corpus", default=None)
    ap.add_argument("--bald", default=str(ROOT / "target/release/bald"),
                    help="Bald executable to benchmark (default: target/release/bald)")
    ap.add_argument("--keep", action="store_true", help="keep linked outputs")
    args = ap.parse_args()

    for tool in ("xcrun", "ld64.lld"):
        if shutil.which(tool) is None:
            raise SystemExit(f"missing {tool}; ld64.lld comes from `brew install lld`")

    sdk = sdk_path()
    sdk_ver = sdk_version()
    apple_clang = subprocess.run(
        ["xcrun", "--find", "clang"], capture_output=True, text=True, check=True
    ).stdout.strip()
    apple_ld = subprocess.run(
        ["xcrun", "--find", "ld"], capture_output=True, text=True, check=True
    ).stdout.strip()
    bald = Path(args.bald).expanduser().resolve(strict=True)
    corpus = Path(args.corpus) if args.corpus else Path(
        os.environ.get("TMPDIR", "/tmp")) / "bald-bench-macho" / f"w{args.n}"
    build_corpus(corpus, args.n, apple_clang)

    objs = ["main.o"] + sorted(
        (p.name for p in corpus.glob("s*.o")), key=lambda s: int(s[1:-2])
    )
    out_stem = corpus / "out"

    print(f"\n== corpus: {args.n} objects, {corpus}")
    print(f"== host:   {os.uname().machine}, {os.cpu_count()} logical CPUs, SDK {Path(sdk).name}")
    print(f"\n== correctness (every linker's output is executed)")
    cmds = linkers(sdk, sdk_ver, objs, out_stem, apple_ld, bald)
    outs = {"bald": f"{out_stem}.bald", "bald --no-fork": f"{out_stem}.baldnf",
            "ld64.lld": f"{out_stem}.lld", "ld (Apple)": f"{out_stem}.ld"}
    cwd = os.getcwd()
    os.chdir(corpus)
    try:
        print("\n== linker identities ==")
        for name, argv in cmds.items():
            executable = Path(argv[0]) if "/" in argv[0] else Path(shutil.which(argv[0]) or "")
            executable = executable.resolve(strict=True)
            print(f"    {name:<15} {sha256(executable)}  {executable}")
        for name, argv in cmds.items():
            verify(name, argv, outs[name], expected_exit(args.n))

        print(f"\n== timing: COLD links, best and median of {args.runs}")
        print("   (bald's cache is off here; a warm relink is reported separately below)")
        names = list(cmds)
        cold_envs = {
            name: controlled_env({"BALD_CACHE": "0"} if name.startswith("bald") else None)
            for name in names
        }
        samples = {name: [] for name in names}
        for name in names:
            warm(cmds[name], Path(outs[name]), expected_exit(args.n), cold_envs[name])
        for round_index in range(args.runs):
            order = names[round_index % len(names):] + names[:round_index % len(names)]
            for name in order:
                samples[name].append(sample(
                    cmds[name], Path(outs[name]), expected_exit(args.n),
                    cold_envs[name], fresh=True,
                ))
        results = {
            name: (min(values), statistics.median(values))
            for name, values in samples.items()
        }
        base = results["bald"][0]
        print(f"    {'linker':<15} {'best':>9} {'median':>9}   vs bald")
        for name, (b, m) in sorted(results.items(), key=lambda kv: kv[1][0]):
            print(f"    {name:<15} {b:>7.2f}ms {m:>7.2f}ms   {b / base:>5.2f}x")

        # The warm path is a real and separately interesting number — it is
        # what an edit-compile-link loop sees — but it is not a link, and
        # putting it in the table above would compare it against linkers that
        # cannot do it.
        warm_samples = bench(cmds["bald --no-fork"], args.runs,
                             Path(outs["bald --no-fork"]), expected_exit(args.n),
                             fresh=False)
        print(f"\n== warm relink (unchanged inputs, cache on): "
              f"best {min(warm_samples):.2f}ms  "
              f"median {statistics.median(warm_samples):.2f}ms")
        print("   This is the null-link fast path, NOT a link: no input is re-read.")
    finally:
        os.chdir(cwd)
        if not args.keep:
            for p in outs.values():
                Path(p).unlink(missing_ok=True)
                Path(f"{p}.bald-cache").unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
