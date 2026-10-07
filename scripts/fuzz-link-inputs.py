#!/usr/bin/env python3
"""End-to-end mutation fuzzing of Mach-O and COFF/CodeView links.

    scripts/fuzz-link-inputs.py BALD OUT_DIR [--seconds N] [--workers N] [--target T ...]

The cargo-fuzz targets stop at parsing. This links: it compiles small C and
C++ programs with clang for each target (Mach-O arm64 and x86-64, COFF x64
and ARM64 with CodeView), mutates one object of a link per execution, runs
BALD on the whole link and records every execution that panics, dies of a
signal or hangs. Findings are deduplicated by panic location (or signal) and
saved under OUT_DIR/findings/<key>/ with the inputs, command and stderr, so
each can be replayed with `replay.sh` there. A malformed input must produce
an error, never a crash.
"""

import argparse
import hashlib
import multiprocessing
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCES = {
    "calls.c": """
extern int helper(int);
extern int counter;
static const char *names[] = {"zero", "one", "two", "three"};
int table(int x) {
    switch (x) { case 0: return 7; case 1: return 11; case 2: return 13; case 3: return 17;
                 case 4: return 19; case 5: return 23; default: return names[x & 3][0]; }
}
int main(void) { counter += helper(3); return table(counter) + (int)(long)names[1]; }
""",
    "helper.c": """
int counter = 1;
static int scratch[64];
__attribute__((weak)) int weak_value = 5;
double scale = 2.5;
int helper(int x) { scratch[x & 63] += x; return x * (int)scale + weak_value + scratch[1]; }
""",
    "objects.cpp": """
struct Base { virtual ~Base() {} virtual int get() const { return 1; } };
struct Derived : Base { int value; explicit Derived(int v) : value(v) {} int get() const override { return value; } };
template <typename T> T twice(T x) { return x + x; }
static Derived global_object(4);
int use_objects(int x) {
    Base *b = x ? static_cast<Base *>(&global_object) : nullptr;
    return twice(b ? b->get() : 0) + twice<long>(x);
}
""",
}

TARGETS = {
    "macho-arm64": ("arm64-apple-macos11", ".o", ["-arch", "arm64"]),
    "macho-x86_64": ("x86_64-apple-macos11", ".o", ["-arch", "x86_64"]),
    "coff-x64": ("x86_64-pc-windows-msvc", ".obj", []),
    "coff-arm64": ("aarch64-pc-windows-msvc", ".obj", []),
}

INTERESTING32 = [0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF,
                 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF]


def build_seeds(work: Path, targets):
    """Per target, link sets that each link cleanly: a debug and an optimized
    build of every source (plus a runtime stub on COFF)."""
    seeds = {}
    for name, (triple, suffix, _) in TARGETS.items():
        if name not in targets:
            continue
        for variant, base in (("g", ["-g"]), ("o2", ["-O2"])):
            objects = []
            sources = dict(SOURCES)
            if name.startswith("coff"):
                # There is no C runtime: define what the C++ object's static
                # constructor needs.
                sources["runtime.cpp"] = (
                    'extern "C" int atexit(void (*f)(void)) { (void)f; return 0; }\n'
                    "void operator delete(void *) noexcept {}\n"
                    "void operator delete(void *, decltype(sizeof 0)) noexcept {}\n")
            for source, text in sources.items():
                src = work / source
                src.write_text(text)
                flags = list(base)
                if name.startswith("coff"):
                    flags += ["-gcodeview"] if variant == "g" else []
                    flags += ["-fno-exceptions", "-fno-rtti"] if source.endswith(".cpp") else []
                out = work / f"{name}-{variant}-{Path(source).stem}{suffix}"
                subprocess.run(["clang", f"--target={triple}", "-c", *flags, "-ffunction-sections",
                                "-w", str(src), "-o", str(out)], check=True)
                objects.append(out.read_bytes())
            seeds[f"{name}/{variant}"] = objects
    return seeds


def stage(seeds, key, scratch: Path, mutated=None, data=None):
    target = key.split("/")[0]
    inputs = []
    for index, original in enumerate(seeds[key]):
        path = scratch / f"in{index}{TARGETS[target][1]}"
        path.write_bytes(data if index == mutated else original)
        inputs.append(path)
    out = scratch / ("out.dylib" if target.startswith("macho") else "out.exe")
    return target, inputs, out


def check_seeds(bald, seeds, work: Path):
    """Every unmutated link must succeed, or mutations would only exercise an
    early error path."""
    for key in seeds:
        target, inputs, out = stage(seeds, key, work)
        proc = subprocess.run(link_command(bald, target, out, inputs), capture_output=True,
                              text=True, env=dict(os.environ, BALD_CACHE="0"))
        if proc.returncode:
            raise SystemExit(f"{key}: the unmutated link fails:\n{proc.stderr}")


def link_command(bald, target, out: Path, inputs):
    if target.startswith("macho"):
        return [bald, "--no-fork", *TARGETS[target][2], "-platform_version", "macos", "11.0", "11.0",
                "-dylib", "-undefined", "dynamic_lookup", "-o", str(out), *map(str, inputs)]
    return [bald, "--no-fork", "-e", "main", "-o", str(out), *map(str, inputs), "/debug:full"]


def mutate(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.choice((1, 1, 2, 3, 4, 8))):
        if not buf:
            break
        kind = rng.random()
        # Headers, load commands and section tables sit near the start.
        limit = len(buf) if rng.random() < 0.5 else min(len(buf), 1024)
        at = rng.randrange(limit)
        if kind < 0.35:
            buf[at] ^= 1 << rng.randrange(8)
        elif kind < 0.7:
            at &= ~3
            if at + 4 <= len(buf):
                buf[at:at + 4] = rng.choice(INTERESTING32 + [rng.randrange(1 << 32), len(buf),
                                             len(buf) + rng.randrange(64)]).to_bytes(4, "little")
        elif kind < 0.8:
            buf[at] = rng.randrange(256)
        elif kind < 0.9:
            end = min(len(buf), at + rng.randrange(1, 64))
            buf[at:end] = bytes(end - at)
        else:
            del buf[rng.randrange(len(buf) // 2, len(buf)):]
    return bytes(buf)


def classify(proc_returncode, stderr):
    found = re.search(r"panicked at ([^\n:]+:\d+):\d+", stderr)
    if found:
        return "panic " + found.group(1)
    if proc_returncode < 0:
        return "signal " + signal.Signals(-proc_returncode).name
    return None


def worker(args):
    bald, out_dir, seeds, seconds, seed = args
    rng = random.Random(seed)
    findings = {}
    executions = 0
    deadline = time.monotonic() + seconds
    with tempfile.TemporaryDirectory(prefix="fuzz-link-", dir="/dev/shm") as scratch:
        scratch = Path(scratch)
        while time.monotonic() < deadline:
            key = rng.choice(sorted(seeds))
            victim = rng.randrange(len(seeds[key]))
            target, inputs, out = stage(seeds, key, scratch, victim,
                                        mutate(seeds[key][victim], rng))
            command = link_command(bald, target, out, inputs)
            # Many links run at once: two workers each keeps the host responsive.
            env = dict(os.environ, RUST_BACKTRACE="1", BALD_CACHE="0", RAYON_NUM_THREADS="2")
            try:
                proc = subprocess.run(command, capture_output=True, timeout=20, env=env)
                stderr = proc.stderr.decode(errors="replace")
                finding = classify(proc.returncode, stderr)
            except subprocess.TimeoutExpired:
                stderr, finding = "timeout", "hang"
            executions += 1
            if finding and finding not in findings:
                findings[finding] = 1
                slug = hashlib.sha256(finding.encode()).hexdigest()[:12]
                case = Path(out_dir) / "findings" / f"{target}-{slug}"
                if not case.exists():
                    case.mkdir(parents=True, exist_ok=True)
                    for path in inputs:
                        shutil.copy(path, case / path.name)
                    (case / "key").write_text(finding + "\n")
                    (case / "stderr").write_text(stderr)
                    replay = [str(case / p.name) if p in inputs else str(p) for p in
                              map(Path, command)]
                    replay[replay.index(str(out))] = "/tmp/fuzz-replay.out"
                    (case / "replay.sh").write_text(
                        "#!/bin/sh\nRUST_BACKTRACE=1 BALD_CACHE=0 RAYON_NUM_THREADS=2 exec "
                        + " ".join(f"'{part}'" for part in replay) + "\n")
                    (case / "replay.sh").chmod(0o755)
            elif finding:
                findings[finding] += 1
    return executions, findings


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bald")
    parser.add_argument("out", type=Path)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    parser.add_argument("--target", action="append", choices=sorted(TARGETS))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    seeds = build_seeds(args.out, args.target or list(TARGETS))
    check_seeds(str(Path(args.bald).resolve()), seeds, args.out)
    jobs = [(str(Path(args.bald).resolve()), str(args.out), seeds, args.seconds, seed)
            for seed in range(args.workers)]
    with multiprocessing.Pool(args.workers) as pool:
        results = pool.map(worker, jobs)
    executions = sum(count for count, _ in results)
    merged = {}
    for _, findings in results:
        for key, hits in findings.items():
            merged[key] = merged.get(key, 0) + hits
    print(f"{executions} executions, {len(merged)} distinct findings")
    for key, hits in sorted(merged.items(), key=lambda item: -item[1]):
        print(f"{hits:8d}  {key}")
    return 1 if merged else 0


if __name__ == "__main__":
    sys.exit(main())
