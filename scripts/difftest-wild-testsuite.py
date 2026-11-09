#!/usr/bin/env python3
"""Run Wild's integration tests against Bald, differentially.

Wild's tests (wild/tests/sources/elf, about 630 x86-64 cases and 400-500 for
each of AArch64, RISC-V, LoongArch and POWER little-endian) compile
small programs, link each with Wild and with GNU ld and/or LLD, and then
check every output: symbol and section assertions from directives in the
source, the program's exit status, the linkers' messages, and with
`run_all_diffs` linker-diff, which compares the outputs instruction by
instruction, relocation by relocation, against the reference linkers'.

This script runs the suite twice: with Wild, as a baseline, and with Bald
standing in for Wild (scripts/wild-testsuite-linker.py, run as `ld`, Bald's
GNU ld mode). A test that passes with Wild and fails with Bald is a finding.
The assertions apply to the reference linkers' outputs too, so an assertion
failure is a property GNU ld or LLD has and Bald lacks. Tests that use
Wild-only options or Wild's own wording for a diagnostic are findings too,
but not bugs; causes.txt groups them so they read as such.

    scripts/difftest-wild-testsuite.py WORK [--bald PATH] [--revision REV]
        [--arch x86_64,aarch64,...|all] [--expect FILE [--update]]

WORK keeps the Wild checkout and its build, the baseline and the results.
--arch picks the architectures (default x86_64). The others run under QEMU
user mode, as Wild's own `qemu_arch` setting does. They need `qemu-ARCH`
(qemu-aarch64, qemu-riscv64, qemu-loongarch64, qemu-ppc64le) and the GNU
cross toolchain, `TRIPLE-gcc` and /usr/TRIPLE, on PATH;
scripts/provision-test-env.sh installs them.

    WORK/results-SIDE-ARCH.txt   the test logs, SIDE wild or bald
    WORK/findings.tsv     test, cause: the test passes with Wild only
    WORK/causes.txt       findings grouped by cause: Bald's first
                          diagnostic, the failed assertion, or the
                          linker-diff keys that differ
    WORK/build-bald/      each test's inputs and outputs, as the harness
                          left them

Two changes are made to Wild's harness, both switched on only by
BALD_WILD_UNDER_TEST: links that it would run in-process through libwild go
through the `wild` binary instead (so through Bald), and the check that the
output's .comment names Wild is skipped. linker-diff runs with the keys in
scripts/expectations/wild-testsuite/diff-ignore.txt ignored: differences already
recorded in ff79dcc5d:CORRECTNESS-BACKLOG.md, or ones that are Bald's choice (its PLT
format, which linker-diff cannot parse, or its relaxations).

--expect FILE fails the run only when a test listed in FILE stops passing
(the nightly gate, as for the other difftest scripts); --update rewrites
FILE with this run's passes.
"""

import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REVISION = "837de6ccdad9d155299e15f1b4e99eaf9a1cb0b5"
UNDER_TEST = 'std::env::var_os("BALD_WILD_UNDER_TEST").is_none()'
HARNESS_PATCHES = [
    ("    fn can_use_wild_in_process(&self) -> bool {\n        self.linker_env.is_empty()",
     (f"    fn can_use_wild_in_process(&self) -> bool {{\n        {UNDER_TEST}\n"
      "            && self.linker_env.is_empty()")),
    ("                    if !was_linked_with_wild(obj) {",
     (f"                    if !was_linked_with_wild(obj)\n                        && {UNDER_TEST}\n"
      "                    {")),
]


def install(source, destination):
    """Replace `destination`: cargo hard-links target/debug/wild to its deps/
    copy, so writing into it in place would change both."""
    destination.unlink(missing_ok=True)
    shutil.copy2(source, destination)


def is_script(path):
    return path.is_file() and path.read_bytes()[:2] == b"#!"


def checkout(work, revision):
    source = work / "wild"
    if not (source / ".git").exists():
        shutil.rmtree(source, ignore_errors=True)
        subprocess.run(["git", "clone", "-q", "https://github.com/wild-linker/wild.git",
                        str(source)], check=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=source, capture_output=True,
                          text=True, check=True).stdout.strip()
    if head != revision:
        subprocess.run(["git", "checkout", "-q", "--", "."], cwd=source, check=True)
        subprocess.run(["git", "fetch", "-q", "origin", revision], cwd=source, check=True)
        subprocess.run(["git", "checkout", "-q", revision], cwd=source, check=True)
    harness = source / "wild" / "tests" / "integration_tests.rs"
    text = harness.read_text()
    for old, new in HARNESS_PATCHES:
        if new in text:
            continue
        if text.count(old) != 1:
            raise SystemExit(f"{harness}: the harness changed; update HARNESS_PATCHES")
        text = text.replace(old, new)
    harness.write_text(text)
    return source


def build(source):
    """The test executable and the `wild` binary it runs."""
    env = dict(os.environ, CARGO_PROFILE_DEV_DEBUG="0", CARGO_INCREMENTAL="0")
    wild = source / "target" / "debug" / "wild"
    real = wild.with_name("wild.real")
    # A previous run's shim in place of `wild` would look up to date; one
    # written into the hard link poisoned cargo's own copy too.
    if real.exists() and not is_script(real):
        install(real, wild)
    copies = [wild, real, *wild.parent.glob("deps/wild-*")]
    if any(is_script(path) for path in copies):
        for path in copies:
            path.unlink(missing_ok=True)
    output = subprocess.run(
        ["cargo", "test", "--no-run", "-p", "wild-linker", "--test", "integration_tests",
         "--message-format=json"], cwd=source, env=env, stdout=subprocess.PIPE, check=True,
        text=True).stdout
    tests = None
    for line in output.splitlines():
        message = json.loads(line)
        if message.get("profile", {}).get("test") and message.get("executable"):
            tests = Path(message["executable"])
    if tests is None:
        raise SystemExit("cargo built no integration_tests executable")
    install(wild, real)
    return tests, wild, real


ARCHES = {"x86_64": None, "aarch64": "aarch64-linux-gnu", "riscv64": "riscv64-linux-gnu",
          "loongarch64": "loongarch64-linux-gnu", "ppc64le": "powerpc64le-linux-gnu"}


def check_cross(arches):
    missing = [tool for arch in arches if ARCHES[arch]
               for tool in (f"qemu-{arch}", f"{ARCHES[arch]}-gcc", f"{ARCHES[arch]}-g++")
               if not shutil.which(tool)]
    missing += [f"/usr/{ARCHES[arch]}" for arch in arches
                if ARCHES[arch] and not Path(f"/usr/{ARCHES[arch]}").is_dir()]
    if missing:
        raise SystemExit(f"missing for the cross runs: {', '.join(missing)} "
                         "(see scripts/provision-test-env.sh)")


def run(tests, source, work, side, arch, env):
    config = work / f"test-config-{side}.toml"
    ignore = []
    if side == "bald":
        ignore = [line.split("\t")[0] for line in
                  (ROOT / "scripts" / "expectations" / "wild-testsuite" / "diff-ignore.txt")
                  .read_text().splitlines() if line.strip() and not line.startswith("#")]
    config.write_text(f"run_all_diffs = true\nllvm_tools_dir = \"/usr/bin\"\n"
                      f"diff_ignore = {json.dumps(ignore)}\n")
    build_dir = work / f"build-{side}" / arch
    shutil.rmtree(build_dir, ignore_errors=True)
    log = work / f"results-{side}-{arch}.txt"
    if ARCHES[arch]:
        env = dict(env, WILD_TEST_CROSS=arch)
    with open(log, "w") as out:
        subprocess.run([str(tests), f"elf/{arch}/"], cwd=source / "wild", stdout=out,
                       stderr=subprocess.STDOUT, check=False,
                       env=dict(os.environ, WILD_TEST_CONFIG=str(config),
                                WILD_TEST_BUILD_DIR=str(build_dir), **env))
    # Bald's outputs stay, to look into findings.
    if side == "wild":
        shutil.rmtree(build_dir, ignore_errors=True)
    return log


def verdicts(log):
    found = {}
    for line in log.read_text(errors="replace").splitlines():
        match = re.match(r"^test (\S+) +\.\.\. (ok|FAILED|ignored)", line)
        if match:
            found[match.group(1)] = match.group(2)
    return found


def failures(log):
    text = log.read_text(errors="replace")
    return dict(re.findall(r"^---- (\S+) ----\n(.*?)(?=^---- |^failures:\n    |\Z)", text,
                           re.DOTALL | re.MULTILINE))


def normal(text):
    text = re.sub(r"/\S+", "<path>", text)
    text = re.sub(r"0x[0-9a-f]+", "<n>", text)
    return re.sub(r"\d+", "#", text).strip()[:140]


def cause(block):
    if "Validation failed" in block:
        report = block.split("Validation failed", 1)[1]
        # Each difference is a key on a line of its own, then indented values.
        keys = sorted(set(re.findall(r"^([^\s:]+)$", report, re.MULTILINE)) - {"."})
        return "diff: " + ", ".join(keys)[:200]
    lines = [line.strip() for line in block.splitlines() if line.strip()]
    diagnostic = next((line for line in lines if re.match(r"bald: (error|warning)", line)), None)
    expected = re.search(r"Linker expected to report `(.*?)` on std", block)
    if expected:
        # Mostly Wild's own wording for a diagnostic Bald words differently.
        return f"message: expected `{normal(expected.group(1))}`, got " + \
            (normal(diagnostic) if diagnostic else "none")
    if diagnostic and "Unexpected output on stderr" in block:
        return "extra message: " + normal(diagnostic)
    if diagnostic:
        return "link failed: " + normal(diagnostic)
    reasons = [line for line in lines if not line.startswith(
        ("cargo run", "Relink", "To revalidate", "Caused by", "Test failed:", "-- ", "/",
         "WILD_", "Output binary assertions failed"))]
    return normal(reasons[0]) if reasons else "no reason given"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--bald", type=Path, default=ROOT / "target" / "release" / "bald")
    parser.add_argument("--revision", default=REVISION, help="the Wild commit to test with")
    parser.add_argument("--arch", default="x86_64",
                        help=f"comma-separated, of {', '.join(ARCHES)}, or all")
    parser.add_argument("--expect", type=Path, help="tests Bald must still pass")
    parser.add_argument("--update", action="store_true", help="rewrite --expect")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    if not bald.exists():
        raise SystemExit(f"{bald} missing: build bald first")
    arches = list(ARCHES) if args.arch == "all" else args.arch.split(",")
    unknown = set(arches) - set(ARCHES)
    if unknown:
        raise SystemExit(f"unknown --arch {', '.join(sorted(unknown))}")
    check_cross(arches)
    source = checkout(work, args.revision)
    tests, wild, real = build(source)

    for arch in arches:
        stamp = work / f"results-wild-{arch}.version"
        if not stamp.exists() or stamp.read_text().strip() != args.revision:
            print(f"baseline: Wild, {arch}")
            run(tests, source, work, "wild", arch, {})
            stamp.write_text(args.revision + "\n")
    shim = wild.with_name("wild.bald")
    shim.write_text(f"#!/usr/bin/env bash\nexport BALD_WILD_BALD={bald} BALD_WILD_REAL={real}\n"
                    f"exec python3 -I {ROOT / 'scripts' / 'wild-testsuite-linker.py'} \"$@\"\n")
    shim.chmod(0o755)
    try:
        install(shim, wild)
        for arch in arches:
            print(f"candidate: Bald, {arch}")
            run(tests, source, work, "bald", arch, {"BALD_WILD_UNDER_TEST": "1"})
    finally:
        install(real, wild)

    baseline, candidate, blocks = {}, {}, {}
    for arch in arches:
        baseline.update(verdicts(work / f"results-wild-{arch}.txt"))
        candidate.update(verdicts(work / f"results-bald-{arch}.txt"))
        blocks.update(failures(work / f"results-bald-{arch}.txt"))
    findings = sorted(name for name, verdict in baseline.items()
                      if verdict == "ok" and candidate.get(name) != "ok")
    causes = {name: cause(blocks.get(name, "")) for name in findings}
    (work / "findings.tsv").write_text("".join(f"{n}\t{causes[n]}\n" for n in findings))
    grouped = collections.defaultdict(list)
    for name in findings:
        grouped[causes[name]].append(name)
    with open(work / "causes.txt", "w") as out:
        for key, names in sorted(grouped.items(), key=lambda item: -len(item[1])):
            out.write(f"{len(names):5} {key}\n")
            for name in names:
                out.write(f"        {name}\n")
    passes = lambda found: sum(v == "ok" for v in found.values())
    for arch in arches:
        def mine(found, arch=arch):
            return {n: v for n, v in found.items() if n.startswith(f"elf/{arch}/")}
        print(f"{arch:12} Wild passes {passes(mine(baseline)):4}, Bald passes "
              f"{passes(mine(candidate)):4}; {len(mine(dict.fromkeys(findings))):4} "
              "pass with Wild only")
    print(f"details: {work / 'findings.tsv'}, {work / 'causes.txt'}")

    passing = sorted(name for name, verdict in candidate.items() if verdict == "ok")
    if args.expect is None:
        return 1 if findings else 0
    # The file covers every architecture; a run judges the ones it ran.
    def ran(name):
        return name.split("/")[1] in arches

    kept = []
    if args.expect.exists():
        kept = [line for line in args.expect.read_text().splitlines() if line and not ran(line)]
    if args.update:
        args.expect.parent.mkdir(parents=True, exist_ok=True)
        args.expect.write_text("\n".join(sorted(kept + passing)) + "\n")
        print(f"updated {args.expect}: {len(passing)} tests for {', '.join(arches)}")
        return 0
    expected = [line for line in args.expect.read_text().splitlines() if line and ran(line)]
    lost = sorted(set(expected) - set(passing))
    print(f"against {args.expect}: {len(lost)} expected passes lost, "
          f"{len(set(passing) - set(expected))} new")
    for line in lost:
        print(f"  lost: {line}")
    return 1 if lost else 0


if __name__ == "__main__":
    sys.exit(main())
