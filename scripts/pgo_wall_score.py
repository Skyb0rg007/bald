#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Paired wall-time score of PGO candidate binaries on large links.

    scripts/pgo_wall_score.py LARGE_CPP_ROOT OUTPUT_DIR BINARY...

Prints one line per binary after the first: the geometric mean, over the
workloads below, of the median per-round ratio candidate/first. Below 1 is
faster than the first binary (the incumbent).

The instruction gate runs small links on one thread and so cannot see how a
profile lays out the parallel phases of a large link: a profile that passed
it made Chrome links 2-5% slower than no PGO at all. These are default-mode
(forking) links with the cache off, as users run them, on a disk-backed
OUTPUT_DIR. Arms alternate order each round so position effects cancel.
"""

import math
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

# (workload, output mode, extra arguments, rounds). Chrome x86-64 and
# TensorFlow are not in the training corpus; Blender and Chrome arm64 release
# are. The arm64 row is the Mold qualification's closest case, reused output
# without fork. Rounds follow each link's noise, not a common count: repeated
# links vary by about 2-3% (the 0.5-0.75 s links) and 12% (Blender release,
# 0.2 s), so Blender takes twice the rounds.
#
# There is no debug-info row. Chrome debug (2.6 s) was 40% of the scoring time,
# and on 2026-09-29 neither it nor godot, libmergedlo, blender or firefox debug
# told a plain build, the previous profile, or a profile trained without any
# large link apart from the current one beyond noise (all within 0.96-1.03),
# while the release rows did. Blender debug and Godot debug still train.
WORKLOADS = [
    ("chrome-release-x86_64", "reuse", [], 8),
    ("tensorflow-release", "fresh", [], 8),
    ("blender-release", "fresh", [], 16),
    ("chrome-release-arm64", "reuse", ["--no-fork"], 8),
]
AMBIENT = ("BALD_", "WILD_", "RELD_", "RAYON_", "OMP_", "GOMP_", "MALLOC_",
           "MIMALLOC_", "JEMALLOC_", "KMP_", "MOLD_")


def main() -> None:
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    root, out_dir = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    binaries = [str(Path(b).resolve()) for b in sys.argv[3:]]
    out_dir.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(AMBIENT)}
    env["BALD_CACHE"] = "off"
    scores = [[] for _ in binaries]
    for workload, mode, extra, rounds in WORKLOADS:
        cwd = root / workload
        if not (cwd / "rsp").is_file():
            sys.exit(f"pgo-wall: missing {cwd / 'rsp'}")
        out = out_dir / f"{workload}.out"

        def link(binary: str) -> float:
            if mode == "fresh":
                out.unlink(missing_ok=True)
            start = time.perf_counter()
            result = subprocess.run(
                [binary, "@rsp", "-o", str(out), *extra], cwd=cwd, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            elapsed = time.perf_counter() - start
            if result.returncode:
                sys.exit(f"pgo-wall: {workload} failed:\n{result.stderr.decode()}")
            return elapsed

        for binary in binaries:
            link(binary)  # warm inputs, and the output for reuse
        times = [[] for _ in binaries]
        for round_index in range(rounds):
            order = list(range(len(binaries)))
            if round_index % 2:
                order.reverse()
            for i in order:
                times[i].append(link(binaries[i]))
        out.unlink(missing_ok=True)
        for i in range(len(binaries)):
            ratio = math.exp(statistics.median(
                math.log(a / b) for a, b in zip(times[i], times[0])
            ))
            scores[i].append(ratio)
            print(f"pgo-wall: {workload} {mode} arm{i} {ratio:.4f}", file=sys.stderr)
    for i in range(1, len(binaries)):
        print(f"{math.exp(statistics.mean(math.log(r) for r in scores[i])):.6f}")


if __name__ == "__main__":
    main()
