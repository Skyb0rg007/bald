#!/usr/bin/env python3
"""Run GNU ld's own testsuite against Bald, differentially.

binutils' `make check-ld` runs about 3,000 DejaGnu cases (dump tests, link
tests, runtime tests) against the ld it built. This script builds binutils
once, runs the suite with its real ld for a baseline, then again with Bald
standing in as `ld-new`, and reports the cases that pass with GNU ld and
fail with Bald. Tests that fail for GNU ld itself in this environment
(missing compilers, toolchain versions) drop out of the comparison.

    scripts/difftest-gnu-ld-testsuite.py WORK [--bald PATH] [--version 2.44]
        [--exclude ld-ctf,ld-plugin] [--target TRIPLE]

WORK keeps the source, the build and the results between runs; a rerun
reuses the build and the baseline and only reruns Bald. --target builds a
cross binutils (aarch64-linux-gnu, riscv64-linux-gnu, ...) and runs that
target's cases. Most are dump tests, which need only the cross gas and ld;
the ones that run programs need a cross compiler and are left out when
there is none. Results, with -TRIPLE after each name for a --target run:

    WORK/gnu.sum, WORK/bald.sum   the two DejaGnu summaries
    WORK/regressions.tsv          directory, Bald's result, test name
    WORK/causes.txt               regressions grouped by Bald's first
                                  diagnostic, or "dump mismatch"
    WORK/bald-passes.txt          the cases Bald passes, one per line

With --expect FILE (a previous bald-passes.txt, such as the checked-in
scripts/expectations/gnu-ld-testsuite/bald-passes.txt), the run fails only when
a case in FILE no longer passes: the gate for nightly runs, which new
passes do not trip. --update rewrites FILE with this run's passes.

Needs DejaGnu (`runtest`), a C/C++ compiler, bison, flex and texinfo.
Excluded by default: ld-ctf (Bald writes no CTF) and ld-plugin (the GCC LTO
plugin interface).
"""

import argparse
import collections
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sh(command, cwd, log, env=None):
    with open(log, "w") as out:
        result = subprocess.run(command, cwd=cwd, stdout=out, stderr=subprocess.STDOUT,
                                env=dict(os.environ, **(env or {})), check=False)
    return result.returncode


def build(work, version, target):
    source = work / f"binutils-{version}"
    if not source.exists():
        tarball = work / f"binutils-{version}.tar.xz"
        if not tarball.exists():
            url = f"https://ftp.gnu.org/gnu/binutils/binutils-{version}.tar.xz"
            print(f"downloading {url}")
            urllib.request.urlretrieve(url, tarball)
        with tarfile.open(tarball) as archive:
            archive.extractall(work, filter="data")
    tree = work / ("build" + (f"-{target}" if target else ""))
    if not (tree / "ld" / "ld-new.gnu").exists():
        tree.mkdir(exist_ok=True)
        flags = ["--disable-gdb", "--disable-gdbserver", "--disable-sim", "--disable-gprofng",
                 "--disable-nls", "--disable-werror", "--without-zstd"]
        if target:
            flags.append(f"--target={target}")
        if sh([source / "configure", *flags], tree, tree / "configure.log"):
            raise SystemExit(f"configure failed: see {tree / 'configure.log'}")
        jobs = str(os.cpu_count() or 4)
        if sh(["make", f"-j{jobs}", "all-ld", "all-gas", "all-binutils"], tree, tree / "make.log"):
            raise SystemExit(f"build failed: see {tree / 'make.log'}")
        shutil.copy2(tree / "ld" / "ld-new", tree / "ld" / "ld-new.gnu")
    return tree


def check(tree, linker, summary, log):
    ld = tree / "ld" / "ld-new"
    if ld.exists() or ld.is_symlink():
        ld.unlink()
    ld.symlink_to(linker)
    (tree / "ld" / "ld.sum").unlink(missing_ok=True)
    jobs = str(os.cpu_count() or 4)
    sh(["make", f"-j{jobs}", "check-ld"], tree, log, env={"BALD_CACHE": "0"})
    if not ld.is_symlink():
        raise SystemExit(f"make rebuilt {ld} over the linker under test; see {log}")
    shutil.copy2(tree / "ld" / "ld.sum", summary)
    shutil.copy2(tree / "ld" / "ld.log", summary.with_suffix(".log"))


def results(summary):
    found, directory = {}, None
    for line in Path(summary).read_text(errors="replace").splitlines(keepends=True):
        match = re.match(r"Running .*/testsuite/(ld-[^/]+)/", line)
        if match:
            directory = match.group(1)
        match = re.match(r"(PASS|FAIL|XFAIL|XPASS|UNTESTED|UNSUPPORTED|UNRESOLVED|KFAIL): (.*)",
                         line)
        if match:
            found[(directory, match.group(2).strip())] = match.group(1)
    return found


def causes(log, names):
    """Each failing case's first Bald diagnostic, from the DejaGnu log."""
    def normal(text):
        text = re.sub(r"/\S+", "<path>", text)
        text = re.sub(r"0x[0-9a-f]+", "<n>", text)
        return re.sub(r"\d+", "#", text).strip()[:120]

    grouped = collections.defaultdict(list)
    lines = []
    for line in Path(log).read_text(errors="replace").splitlines(keepends=True):
        match = re.match(r"(PASS|FAIL|XFAIL|UNRESOLVED): (.*)", line)
        if not match:
            lines.append(line.rstrip("\n"))
            continue
        name = match.group(2).strip()
        if match.group(1) in ("FAIL", "UNRESOLVED") and name in names:
            first = next((x for x in lines if re.search(
                r"bald: (error|warning)|regexp_diff match failure|^extra (lines|regexps)"
                r"|failed with|panicked|Segmentation|Bus error", x)), None)
            if first is None:
                key = "other"
            elif "regexp_diff" in first or first.startswith("extra "):
                key = "dump mismatch"
            else:
                key = normal(first)
            grouped[key].append(name)
        lines = []
    return grouped


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--bald", type=Path, default=ROOT / "target" / "release" / "bald")
    parser.add_argument("--version", default="2.44")
    parser.add_argument("--exclude", default="ld-ctf,ld-plugin")
    parser.add_argument("--target", help="a cross target triple, such as aarch64-linux-gnu")
    parser.add_argument("--expect", type=Path, help="cases Bald must still pass")
    parser.add_argument("--update", action="store_true", help="rewrite --expect")
    args = parser.parse_args()
    if not shutil.which("runtest"):
        raise SystemExit("DejaGnu's runtest is required")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    if not bald.exists():
        raise SystemExit(f"{bald} missing: build bald first")
    tree = build(work, args.version, args.target)
    suffix = f"-{args.target}" if args.target else ""

    def out(name):
        stem, dot, extension = name.partition(".")
        return work / f"{stem}{suffix}{dot}{extension}"

    if not out("gnu.sum").exists():
        print("baseline: GNU ld")
        check(tree, tree / "ld" / "ld-new.gnu", out("gnu.sum"), out("check-gnu.out"))
    # A copy, so rebuilding Bald mid-run cannot change the binary under test.
    under_test = work / "bald-under-test"
    # A fresh mtime too: make would relink an ld-new older than its objects.
    shutil.copy(bald, under_test)
    print("candidate: Bald")
    check(tree, under_test, out("bald.sum"), out("check-bald.out"))

    excluded = set(filter(None, args.exclude.split(",")))
    gnu, candidate = results(out("gnu.sum")), results(out("bald.sum"))
    regressions = sorted(key for key, verdict in gnu.items()
                         if verdict == "PASS" and candidate.get(key) != "PASS"
                         and key[0] not in excluded)
    with open(out("regressions.tsv"), "w") as file:
        file.writelines(f"{directory}\t{candidate.get((directory, name), 'MISSING')}\t{name}\n" for directory, name in regressions)
    grouped = causes(out("bald.log"), {name for _, name in regressions})
    with open(out("causes.txt"), "w") as file:
        for key, names in sorted(grouped.items(), key=lambda item: -len(item[1])):
            file.write(f"{len(names):5} {key}\n")
            file.writelines(f"        {name}\n" for name in names)
    passing = sorted(f"{d}\t{name}" for (d, name), verdict in candidate.items()
                     if verdict == "PASS")
    out("bald-passes.txt").write_text("\n".join(passing) + "\n")
    passes = lambda found: sum(verdict == "PASS" for verdict in found.values())
    print(f"GNU ld passes {passes(gnu)}, Bald passes {passes(candidate)}; "
          f"{len(regressions)} pass with GNU ld only (excluding {', '.join(sorted(excluded))})")
    print(f"details: {out('regressions.tsv')}, {out('causes.txt')}")
    if args.expect is None:
        return 1 if regressions else 0
    if args.update:
        args.expect.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(out("bald-passes.txt"), args.expect)
        print(f"updated {args.expect}: {len(passing)} cases")
        return 0
    expected = [line for line in args.expect.read_text().splitlines() if line]
    lost = sorted(set(expected) - set(passing))
    gained = len(set(passing) - set(expected))
    print(f"against {args.expect}: {len(lost)} expected passes lost, {gained} new")
    for line in lost:
        print(f"  lost: {line}")
    return 1 if lost else 0


if __name__ == "__main__":
    sys.exit(main())
