#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run GNU gold's separate end-to-end testsuite against Bald on Linux.

    uv run --script scripts/difftest-gold-testsuite.py WORK [--jobs N]
        [--expect FILE [--update]] [--report-only]

Pins binutils-2_44, builds gold, gas and binutils, then runs gold/testsuite
twice with gold and Bald as gold/ld-new (including compiler -B links).
Each side starts with an empty testsuite build directory. make -k builds
all fixtures; a separate check-TESTS runs even when one fixture failed to
build, so unsupported features cannot suppress unrelated tests. Internal
*_unittest executables test gold's implementation and are excluded.

The original shell assertions and executables judge output and behavior;
gold-specific expectations can still be findings rather than Bald bugs.
Only cases passing with gold enter the comparison or pass gate. Full build
and test logs, linker traces, .trs results and source identity stay in WORK.
Both sides always rerun, avoiding stale reference results after tool changes.
Semantic companions then check ELF mapping, native behavior, DWARF, ICF and
explicit symbol policies in separate outputs. --semantic-expect gates Bald
behavior independently of gold failures; original assertions stay unchanged.
Needs make, GCC/G++, bison, flex, texinfo, zlib development files, GDB and
llvm-dwarfdump.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from upstream_testsuite import arguments, checkout, identity, linker_shim, report, run, snapshot, validate
from gold_semantics import run as semantics

REPOSITORY = "https://github.com/RTEMS/sourceware-mirror-binutils-gdb.git"
REVISION = "binutils-2_44"


def build(source, work, jobs):
    print("building GNU gold and its binutils tools", flush=True)
    tree = work / "build"
    tree.mkdir(exist_ok=True)
    configuration = {"source": str(source), "revision": subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()}
    stamp = tree / "bald-build.json"
    if stamp.exists() and json.loads(stamp.read_text()) != configuration:
        raise SystemExit("gold build belongs to another source revision; use a new WORK directory")
    if not (tree / "Makefile").exists():
        flags = ["--enable-gold", "--disable-ld", "--disable-gdb", "--disable-gdbserver",
                 "--disable-sim", "--disable-gprofng", "--disable-nls", "--disable-werror",
                 "--disable-bootstrap", "--without-zstd", "CC=gcc", "CXX=g++"]
        if run([source / "configure", *flags], tree, work / "configure.log"):
            raise SystemExit(f"gold configure failed: see {work / 'configure.log'}")
        stamp.write_text(json.dumps(configuration, indent=2) + "\n")
    # Always restore the actual linker before asking make to update the build.
    saved = tree / "gold/ld-new.reference"
    linker = tree / "gold/ld-new"
    if linker.is_symlink():
        linker.unlink()
        shutil.copy2(saved, linker)
    if (tree / "gold/config.status").exists():
        if run(["./config.status", "testsuite/Makefile", "depfiles"], tree / "gold", work / "depfiles.log"):
            raise SystemExit(f"gold dependency setup failed: see {work / 'depfiles.log'}")
    if run(["make", f"-j{jobs}", "MAKEINFO=true", "all-gold", "all-gas", "all-binutils"],
           tree, work / "build.log"):
        raise SystemExit(f"gold build failed: see {work / 'build.log'}")
    shutil.copy2(linker, saved)
    return tree, saved


def test_names(directory):
    driver = directory / "bald-tests.mk"
    driver.write_text(".PHONY: bald-test-list\nbald-test-list:\n\t@echo $(TESTS)\n")
    names = subprocess.check_output(["make", "--no-print-directory", "-s", "-f", "Makefile",
                                     "-f", driver.name, "bald-test-list"], cwd=directory,
                                    text=True).split()
    return sorted({name for name in names if not name.endswith("_unittest")})


def verdicts(directory, names):
    found = {}
    for name in names:
        record = directory / (name + ".trs")
        text = record.read_text(errors="replace") if record.exists() else ""
        match = re.search(r"^:test-result: (\S+)", text, re.MULTILINE)
        found[name] = {"status": match.group(1) if match else "MISSING"}
    return found


def check(tree, work, side, linker, jobs, timeout):
    print(f"{side}: rebuilding fixtures and running gold's end-to-end tests", flush=True)
    directory = tree / "gold/testsuite"
    # Remove every generated fixture; make clean does not remove all of them.
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir()
    if run(["./config.status", "testsuite/Makefile", "depfiles"], tree / "gold", work / f"{side}-config.log"):
        raise SystemExit(f"could not configure gold testsuite: {work / (side + '-config.log')}")
    names = test_names(directory)
    if not names:
        raise SystemExit("gold configured no end-to-end tests; check the native GCC toolchain")
    trace = work / f"{side}-links.jsonl"
    trace.unlink(missing_ok=True)
    shim = linker_shim(work / f"{side}-linker", linker, trace, "ld.bfd" if side == "bald" else "ld")
    ld = tree / "gold/ld-new"
    ld.unlink()
    ld.symlink_to(shim)
    # The fresh shim must be newer than gold's objects, preventing make from
    # replacing it. Refuse to report if that assumption ever stops holding.
    os.utime(shim, None)
    env = dict(os.environ, BALD_CACHE="0")
    build_code = run(["make", "-k", f"-j{jobs}", "MAKEINFO=true", "check"], directory,
                     work / f"{side}-build-tests.log", env=env, timeout=timeout)
    # check-am depends on all fixtures: a failed fixture can prevent check-TESTS.
    # They have now been attempted. Bypass the aggregate program prerequisites,
    # retaining the original TESTS list, log drivers and exported tool variables.
    test_code = run(["make", "-k", f"-j{jobs}", "check-TESTS", "check_PROGRAMS=",
                     "check_SCRIPTS=", "TESTS=" + " ".join(names)], directory,
                    work / f"{side}-check.log", env=env, timeout=timeout)
    if not ld.is_symlink() or ld.resolve() != shim.resolve():
        raise SystemExit("make replaced the linker shim; refusing an invalid comparison")
    if not trace.exists() or not trace.stat().st_size:
        raise SystemExit(f"{side}: no linker invocations captured; inspect build-tests.log")
    found = verdicts(directory, names)
    destination = work / f"{side}-testsuite"
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(directory, destination, symlinks=True)
    (work / f"{side}-status.json").write_text(json.dumps(
        {"fixture_build": build_code, "check": test_code}, indent=2) + "\n")
    if build_code == 124 or test_code == 124:
        raise SystemExit(f"{side} timed out; partial results are in {destination}")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--revision", default=REVISION)
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 4))
    parser.add_argument("--timeout", type=int, default=1800, help="seconds per make phase")
    parser.add_argument("--semantic-expect", type=Path, help="candidate behavior passes to preserve, independently of gold")
    args = parser.parse_args()
    validate(args, parser)
    if sys.platform != "linux":
        parser.error("gold's native end-to-end suite requires Linux")
    if args.jobs < 1 or args.timeout < 1:
        parser.error("--jobs and --timeout must be positive")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = snapshot(args.bald, work / "bald-under-test")
    source, revision = checkout(work, REPOSITORY, args.revision, args.source)
    tree, reference = build(source, work, args.jobs)
    try:
        baseline = check(tree, work, "reference", reference, args.jobs, args.timeout)
        candidate = check(tree, work, "bald", bald, args.jobs, args.timeout)
    finally:
        ld = tree / "gold/ld-new"
        if ld.is_symlink():
            ld.unlink()
            shutil.copy2(reference, ld)
    metadata = {"suite": "GNU gold", "revision": revision, "tag": args.revision,
                "bald_binary": identity(bald), "reference_binary": identity(reference),
                "gcc": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
                "gold": subprocess.check_output([str(reference), "--version"], text=True).splitlines()[0]}
    raw_status = report(work, baseline, candidate, metadata, args)
    semantic_status = semantics(work, source, bald, reference, args.semantic_expect,
                                args.update and args.semantic_expect is not None)
    return raw_status or semantic_status


if __name__ == "__main__":
    sys.exit(main())
