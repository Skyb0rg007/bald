#!/usr/bin/env python3
"""Time edited Cargo dev builds on the filesystem containing --directory."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


# One log per invocation, including when Cargo links several targets at once.
SHIM = """#!/bin/sh
set -eu
out=
prev=
for arg in "$@"; do
    if [ "$prev" = -o ]; then out=$arg; fi
    prev=$arg
done
# Long Rust links pass their arguments in a response file.
if [ -z "$out" ]; then out=$("$BENCH_PYTHON" "$BENCH_OUTPUT_ARG" "$@"); fi
case "$out" in /*) ;; *) out="$PWD/$out";; esac
log=$(mktemp "$BENCH_LOG/link.XXXXXX")
printf '%s\\n' "$out" >"$log"
if [ "$BENCH_CASE" = workaround ]; then
    cache="$BENCH_CACHE$out.bald-cache"
    mkdir -p "$(dirname "$cache")"
    set -- "$@" "--cache=$cache" --build-id=sha1
else
    set -- "$@" --build-id=none
fi
exec "$BENCH_BALD" "$@" --stats 2>>"$log"
"""

# Prints the -o operand from the arguments, expanding (nested) response
# files with the GNU quoting Clang and rustc write.
OUTPUT_ARG = """import shlex, sys
def expand(args, depth=0):
    for arg in args:
        if arg.startswith("@") and depth < 8:
            try:
                text = open(arg[1:], encoding="utf-8", errors="surrogateescape").read()
            except OSError:
                yield arg
                continue
            yield from expand(shlex.split(text), depth + 1)
        else:
            yield arg
args = list(expand(sys.argv[1:]))
print(next((b for a, b in zip(args, args[1:]) if a == "-o"), ""))
"""


def output(*cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def under(root, path):
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"{path} escapes the benchmark checkout")
    return resolved


def prepare(args, run):
    project = run / "project"
    if args.project:
        revision = output("git", "-C", args.project, "rev-parse", "HEAD")
        subprocess.run(["git", "clone", "--quiet", "--local", "--no-hardlinks", "--no-checkout", args.project, project], check=True)
        subprocess.run(["git", "-C", project, "checkout", "--quiet", "--detach", revision], check=True)
        source = under(project, args.edit)
        versions = [source.read_bytes(), args.alternate.read_bytes()]
        if versions[0] == versions[1]:
            raise ValueError("the alternate source is identical to the committed file")
        return under(project, args.manifest), source, versions, "", revision

    (project / "src").mkdir(parents=True)
    manifest = project / "Cargo.toml"
    manifest.write_text('[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\n')
    extra_object = ""
    if args.payload_mib:
        # An unchanged object grows the ELF without making rustc regenerate
        # a GiB of data on every edit. Distinct blocks avoid ZFS compression.
        rng = random.Random(3)
        with (project / "payload.bin").open("wb") as payload:
            for _ in range(args.payload_mib):
                payload.write(rng.randbytes(1 << 20))
        (project / "payload.s").write_text('.section .debug_bald_bench,"",@progbits\n.incbin "payload.bin"\n.section .note.GNU-stack,"",@progbits\n')
        subprocess.run([args.clang, "-c", "payload.s", "-o", "payload.o"], cwd=project, check=True)
        extra_object = str(project / "payload.o")
    variants = [f'fn main() {{ println!("{{}}", std::hint::black_box({i}u64)); }}\n'.encode() for i in range(2)]
    return manifest, project / "src/main.rs", variants, extra_object, None


def final_link(logs, executable):
    candidates = []
    for path in logs.glob("link.*"):
        name, _, text = path.read_text(errors="replace").partition("\n")
        linked = Path(name)
        if linked.is_file() and linked.samefile(executable):
            return path, text
        if linked.name == executable.name or re.fullmatch(re.escape(executable.name.replace("-", "_")) + r"-[0-9a-f]{16}", linked.name):
            candidates.append((path, text))
    if len(candidates) != 1:
        raise RuntimeError(f"cannot identify the final link for {executable} in {logs}")
    return candidates[0]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bald", type=Path, required=True, help="candidate bald executable")
    p.add_argument("--baseline", type=Path, help="also time this binary with its default cache and no build ID")
    p.add_argument("--directory", type=Path, required=True, help="filesystem for all outputs and caches")
    p.add_argument("--edits", type=int, default=8, help="measured edits after two priming builds")
    p.add_argument("--pause-ms", type=int, default=0, help="idle time before each edit round, outside timing")
    p.add_argument("--payload-mib", type=int, default=0, help="extra synthetic ELF debug data")
    p.add_argument("--clang", default="clang")
    p.add_argument("--project", type=Path, help="benchmark a detached copy of a local Git checkout at HEAD")
    p.add_argument("--manifest", default="Cargo.toml", help="manifest relative to that checkout")
    p.add_argument("--bin", help="Cargo binary target in the real project")
    p.add_argument("--edit", help="tracked source path relative to the real project root")
    p.add_argument("--alternate", type=Path, help="second complete version of the edited source")
    args = p.parse_args()
    if args.edits < 1 or args.payload_mib < 0 or args.pause_ms < 0:
        p.error("edits must be positive and payload size and pause must be nonnegative")
    if args.project and (not all([args.edit, args.alternate, args.bin]) or args.payload_mib):
        p.error("--project requires --edit, --alternate and --bin, and uses its own payload")
    if not args.project and (args.edit or args.alternate or args.bin):
        p.error("--edit, --alternate and --bin require --project")
    clang = shutil.which(args.clang)
    if not clang:
        p.error(f"cannot find Clang driver {args.clang}")
    args.clang = os.path.abspath(clang)
    args.directory.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="bald-cargo-", dir=args.directory.resolve()))
    print(f"Results in {run}", flush=True)
    manifest, source, variants, extra_object, rev = prepare(args, run)
    cwd = manifest.parent
    host = re.search(r"^host: (.+)$", output("rustc", "-vV", cwd=cwd), re.M)[1]
    shim = run / "ld-shim"
    shim.write_text(SHIM)
    shim.chmod(0o755)
    output_arg = run / "output-arg.py"
    output_arg.write_text(OUTPUT_ARG)
    driver = run / "clang"
    driver.write_text('#!/bin/sh\nset -eu\nif [ -n "$BENCH_OBJECT" ]; then set -- "$@" "$BENCH_OBJECT"; fi\nexec "$BENCH_CLANG" "$@" "--ld-path=$BENCH_LD"\n')
    driver.chmod(0o755)
    candidate = args.bald.resolve(strict=True)
    cases = {"candidate": candidate, "workaround": args.baseline.resolve(strict=True) if args.baseline else candidate}
    if args.baseline:
        cases["baseline"] = args.baseline.resolve(strict=True)
    metadata = dict(kernel=platform.release(), filesystem=output("stat", "-f", "-c", "%T", run),
                    cargo=output("cargo", "-V", cwd=cwd), rustc=output("rustc", "-V", cwd=cwd),
                    clang=output(args.clang, "--version").splitlines()[0], revision=rev, payload_mib=args.payload_mib,
                    edits=args.edits, pause_ms=args.pause_ms, binaries={k: str(v) for k, v in cases.items()})
    if metadata["filesystem"] == "zfs" and shutil.which("findmnt"):
        dataset = output("findmnt", "-n", "-o", "SOURCE", "--target", run)
        metadata["dataset"] = dataset
        for field, command in [
            ("zfs_version", ["zfs", "version"]),
            ("properties", ["zfs", "get", "-Hp", "compression,recordsize,dedup,sync", dataset]),
            ("block_cloning", ["zpool", "get", "-Hp", "feature@block_cloning", dataset.split("/")[0]]),
        ]:
            if shutil.which(command[0]):
                probe = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                metadata[field] = probe.stdout.strip()
    (run / "environment.json").write_text(json.dumps(metadata, indent=2))
    rows = []
    for i in range(args.edits + 2):
        if i:
            time.sleep(args.pause_ms / 1000)
        source.write_bytes(variants[i % 2])
        order = list(cases)
        for case in order[i % len(order):] + order[:i % len(order)]:
            logs = run / case / str(i)
            logs.mkdir(parents=True)
            env = dict(os.environ)
            for key in ["BALD_CACHE", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]:
                env.pop(key, None)
            env.update(CARGO_TARGET_DIR=str(run / case / "target"), CARGO_BUILD_BUILD_DIR=str(run / case / "target"),
                       BENCH_LOG=str(logs), BENCH_CASE=case, BENCH_BALD=str(cases[case]), BENCH_CACHE=str(run / case / "cache"))
            env[f"CARGO_TARGET_{host.upper().replace('-', '_')}_LINKER"] = str(driver)
            env.update(BENCH_CLANG=args.clang, BENCH_LD=str(shim), BENCH_OBJECT=extra_object,
                       BENCH_PYTHON=sys.executable, BENCH_OUTPUT_ARG=str(output_arg))
            binary = args.bin or "probe"
            cmd = ["cargo", "build", "--quiet", "--manifest-path", str(manifest), "--bin", binary, "--message-format=json-render-diagnostics"]
            start = time.monotonic_ns()
            build = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, text=True)
            elapsed = (time.monotonic_ns() - start) / 1e6
            if build.returncode:
                raise RuntimeError(f"cargo exited {build.returncode}; linker logs in {logs}")
            messages = [json.loads(line) for line in build.stdout.splitlines()]
            exe, = [Path(m["executable"]) for m in messages if m.get("reason") == "compiler-artifact"
                    and m.get("executable") and m["target"]["name"] == binary]
            log, stats = final_link(logs, exe)
            verdict = next((v for token, v in [("patch-link:", "patch"), ("null-link:", "null"), ("replace-link:", "re-place"), ("write:", "full")]
                            if token in stats), "unknown")
            if not args.project and (output(exe) != str(i % 2) or exe.stat().st_size < args.payload_mib * (1 << 20)):
                raise RuntimeError(f"incorrect executable or missing ELF payload: {exe}")
            retention = re.search(r"^bald: output retention: (.+)$", stats, re.M)
            reasons = re.findall(r"^bald: (?:incremental re-place not tried|fast relink declined): (.+)$", stats, re.M)
            row = dict(decline_reasons=reasons if verdict == "full" else [], retention=retention[1] if retention else None, case=case, iteration=i, measured=i >= 2, cargo_ms=elapsed, verdict=verdict,
                       elf_bytes=exe.stat().st_size, linker_log=str(log.relative_to(run)))
            rows.append(row)
            with (run / "samples.jsonl").open("a") as f:
                print(json.dumps(row), file=f)
            print(f"{case:10s} {i:3d} {elapsed:9.1f} ms  {verdict}", flush=True)
    for case in cases:
        warm = [r for r in rows if r["case"] == case and r["measured"]]
        print(case, f'median {statistics.median(r["cargo_ms"] for r in warm):.1f} ms', dict(Counter(r["verdict"] for r in warm)))


if __name__ == "__main__":
    main()
