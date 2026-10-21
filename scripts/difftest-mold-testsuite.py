#!/usr/bin/env python3
"""Run mold's own test suite against Bald, differentially.

mold's tests (tests/*.sh) are several hundred shell scripts. Each compiles
small programs, links them through `$CC -B.` (so with whatever `ld` is in its
working directory) or by calling `./mold` itself, and checks what mold
promises: the program's output, `readelf` facts, a diagnostic. Most check
behaviour, not exact layout. Many assume mold's semantics where GNU ld's
differ (positional --as-needed, mold's own options and messages), so mold
itself is not the oracle. Each test runs five times, with the linker
standing in as `mold`, `ld` and `ld.lld` in its working directory:

    mold       the baseline the suite was written against
    gnu, lld   GNU ld and LLD, the references
    bald-gnu   Bald as `ld`, its GNU ld mode
    bald-lld   Bald as `ld.lld`, its LLD mode

A test is a finding when its mode's reference passes it and Bald does not.
Tests only mold passes are listed separately, as leads.

    scripts/difftest-mold-testsuite.py WORK [--bald PATH] [--mold PATH]
        [--gnu-ld PATH] [--lld PATH] [--version v3.0.0] [--jobs N]
        [--arch x86_64,aarch64,...|all] [--expect FILE [--update]]

WORK keeps the mold checkout, the binary built from it (unless --mold names
one) and the results. --arch picks the architectures (default x86_64). The
others run as mold's runner runs them with TRIPLE set: compiled with
`TRIPLE-gcc` and run under `qemu-ARCH -L /usr/TRIPLE`, with
/usr/TRIPLE/bin/ld as the GNU ld reference (--gnu-ld names the x86-64 one),
and without the mold side, which only gives x86-64 leads.
scripts/provision-test-env.sh installs the toolchains.

    WORK/results-SIDE-ARCH.tsv     test, PASS/FAIL/SKIP, seconds
    WORK/findings.tsv              mode, ARCH/test: the reference passes,
                                   Bald not
    WORK/mold-only.tsv             tests mold passes and both references fail
    WORK/causes.txt                findings grouped by Bald's first diagnostic
                                   or the failing command
    WORK/logs/ARCH/SIDE/TEST.log   each test's output

--expect FILE fails the run only when a `mode<TAB>ARCH/test` listed in FILE
for an architecture this run covers stops passing (the nightly gate, as for
difftest-gnu-ld-testsuite.py); --update rewrites those lines of FILE with
this run's passes.
"""

import argparse
import collections
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def checkout(work, version):
    source = work / f"mold-{version}"
    if not (source / "tests" / "common.inc").exists():
        shutil.rmtree(source, ignore_errors=True)
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", version,
                        "https://github.com/rui314/mold.git", str(source)], check=True)
    return source


def build_mold(source, work):
    built = work / "mold-bin"
    if not (built / "mold").exists():
        print(f"building mold from {source}")
        subprocess.run(["cargo", "build", "--release", "--locked"], cwd=source, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(work / "mold-target")))
        built.mkdir(exist_ok=True)
        for name in ("mold", "mold-wrapper.so"):
            shutil.copy2(work / "mold-target" / "release" / name, built / name)
        shutil.rmtree(work / "mold-target", ignore_errors=True)
    return built / "mold"


ARCHES = {"x86_64": None, "aarch64": "aarch64-linux-gnu", "riscv64": "riscv64-linux-gnu",
          "loongarch64": "loongarch64-linux-gnu", "ppc64le": "powerpc64le-linux-gnu"}


def check_cross(arches):
    missing = [tool for arch in arches if ARCHES[arch]
               for tool in (f"qemu-{arch}", f"{ARCHES[arch]}-gcc", f"{ARCHES[arch]}-g++",
                            f"/usr/{ARCHES[arch]}/bin/ld")
               if not shutil.which(tool)]
    if missing:
        raise SystemExit(f"missing for the cross runs: {', '.join(missing)} "
                         "(see scripts/provision-test-env.sh)")


def work_dir(work, side, linker, invoked_as, wrapper):
    """mold's runner layout: tests run from a directory holding the linker as
    `mold`, `ld` and `ld.lld`, and mold-wrapper.so for `-run`. A linker that
    picks its mode by name is started as `invoked_as` whichever is run."""
    directory = work / f"run-{side}"
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    for name in ("mold", "ld", "ld.lld"):
        if invoked_as is None:
            (directory / name).symlink_to(linker)
        else:
            script = directory / name
            script.write_text(f'#!/usr/bin/env bash\nexec -a {invoked_as} "{linker}" "$@"\n')
            script.chmod(0o755)
    if wrapper is not None and wrapper.exists():
        (directory / "mold-wrapper.so").symlink_to(wrapper)
    return directory


def run_test(script, directory, logs, timeout, triple):
    start = time.monotonic()
    env = dict(os.environ, LC_ALL="C", BALD_CACHE="0")
    for name in ("TRIPLE", "MACHINE", "CPU"):
        env.pop(name, None)
    if triple:
        env["TRIPLE"] = triple
    try:
        result = subprocess.run(["bash", str(script)], cwd=directory, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=timeout, check=False)
        text = result.stdout.decode("utf-8", "replace")
        code = result.returncode
    except subprocess.TimeoutExpired as expired:
        text = (expired.stdout or b"").decode("utf-8", "replace") + "\ntimeout\n"
        code = -9
    (logs / f"{script.stem}.log").write_text(text)
    # The scripts trace with `set -x`: the verdict is a line of its own.
    lines = [line.strip() for line in text.splitlines()]
    if code == 0 and any(line == "skipped" or line.endswith(" skipped") for line in lines):
        verdict = "SKIP"
    elif code == 0 and any(line == "OK" or line.endswith(" OK") for line in lines):
        verdict = "PASS"
    else:
        verdict = "FAIL"
    return script.stem, verdict, time.monotonic() - start


def run_suite(tests, directory, logs, jobs, timeout, triple):
    logs.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = [pool.submit(run_test, t, directory, logs, timeout, triple) for t in tests]
        return {name: (verdict, seconds) for name, verdict, seconds in
                (f.result() for f in futures)}


def cause(log):
    """The failing command and Bald's first diagnostic, normalized."""
    text = log.read_text(errors="replace")
    failed = next((line for line in text.splitlines() if line.startswith("command failed:")), "")
    failed = re.sub(r"^command failed: \d+: ", "", failed)
    diagnostic = next((line for line in text.splitlines() if re.match(r"bald: (error|warning)", line)),
                      "")
    if "timeout" in text.splitlines()[-1:]:
        return "timeout"
    key = diagnostic or failed or "no diagnostic"
    key = re.sub(r"(out/test/\S+|/\S+)", "<path>", key)
    key = re.sub(r"\d+", "#", key)
    return key[:140]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--bald", type=Path, default=ROOT / "target" / "release" / "bald")
    parser.add_argument("--mold", type=Path, help="a mold binary (default: build one)")
    parser.add_argument("--gnu-ld", type=Path, default=Path(shutil.which("ld.bfd") or "/usr/bin/ld"),
                        help="the GNU ld reference")
    parser.add_argument("--lld", type=Path, help="the LLD reference (default: the pinned one)")
    parser.add_argument("--version", default="v3.0.0")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--timeout", type=int, default=180)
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
    source = checkout(work, args.version)
    mold = args.mold.resolve() if args.mold else build_mold(source, work)
    wrapper = mold.parent / "mold-wrapper.so"
    tests = sorted((source / "tests").glob("*.sh"))

    lld = args.lld or Path(subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "reference_lld.py"), "ld.lld"],
        capture_output=True, text=True, check=True).stdout.strip())
    # results[side][ARCH/test] = (verdict, seconds)
    results = collections.defaultdict(dict)
    for arch in arches:
        triple = ARCHES[arch]
        gnu = Path(f"/usr/{triple}/bin/ld") if triple else args.gnu_ld.resolve()
        # mold itself only gives leads (tests the references fail), and
        # those are an x86-64 question; under QEMU its runs would double
        # the time.
        sides = {
            **({"mold": (mold, None, wrapper)} if not triple else {}),
            "gnu": (gnu, "ld", None),
            "lld": (lld.resolve(), "ld.lld", None),
            "bald-gnu": (bald, "ld", None),
            "bald-lld": (bald, "ld.lld", None),
        }
        for side, (linker, invoked_as, side_wrapper) in sides.items():
            table = work / f"results-{side}-{arch}.tsv"
            stamp = table.with_suffix(".version")
            identity = f"{args.version} {linker} {invoked_as}"
            if not side.startswith("bald") and table.exists() and stamp.exists() and \
                    stamp.read_text().strip() == identity:
                found = {line.split("\t")[0]: (line.split("\t")[1], 0.0)
                         for line in table.read_text().splitlines()}
            else:
                print(f"running {len(tests)} tests with {side} for {arch}")
                directory = work_dir(work, side, linker, invoked_as, side_wrapper)
                logs = work / "logs" / arch / side
                shutil.rmtree(logs, ignore_errors=True)
                found = run_suite(tests, directory, logs, args.jobs, args.timeout, triple)
                table.write_text("".join(f"{name}\t{verdict}\t{seconds:.1f}\n"
                                         for name, (verdict, seconds) in sorted(found.items())))
                stamp.write_text(identity + "\n")
            results[side].update({f"{arch}/{name}": value for name, value in found.items()})

    def passes(side, name):
        return results[side].get(name, ("MISSING",))[0] == "PASS"

    findings = [(mode, name) for mode in ("gnu", "lld") for name in sorted(results[mode])
                if passes(mode, name) and not passes(f"bald-{mode}", name)]
    (work / "findings.tsv").write_text("".join(f"{m}\t{n}\n" for m, n in findings))
    mold_only = sorted(name for name in results["mold"] if passes("mold", name)
                       and not passes("gnu", name) and not passes("lld", name))
    (work / "mold-only.tsv").write_text("".join(f"{n}\n" for n in mold_only))
    grouped = collections.defaultdict(list)
    for mode, name in findings:
        arch, test = name.split("/", 1)
        grouped[cause(work / "logs" / arch / f"bald-{mode}" / f"{test}.log")].append(
            f"{mode}: {name}")
    with open(work / "causes.txt", "w") as out:
        for key, names in sorted(grouped.items(), key=lambda item: -len(item[1])):
            out.write(f"{len(names):5} {key}\n")
            for name in names:
                out.write(f"        {name}\n")
    for arch in arches:
        for side in results:
            found = [v for n, (v, _) in results[side].items() if n.startswith(f"{arch}/")]
            if not found:
                continue
            print(f"{arch:12} {side:9} {found.count('PASS'):4} pass {found.count('SKIP'):4} skip")
    print(f"{len(findings)} findings (a reference passes, Bald in its mode does not); "
          f"{len(mold_only)} tests only mold passes")
    print(f"details: {work / 'findings.tsv'}, {work / 'causes.txt'}, {work / 'mold-only.tsv'}")

    passing = sorted(f"{mode}\t{name}" for mode in ("gnu", "lld") for name in results[mode]
                     if passes(f"bald-{mode}", name))
    if args.expect is None:
        return 1 if findings else 0

    # The file covers every architecture; a run judges the ones it ran.
    def ran(line):
        return line.split("\t")[1].split("/")[0] in arches

    kept = []
    if args.expect.exists():
        kept = [line for line in args.expect.read_text().splitlines() if line and not ran(line)]
    if args.update:
        args.expect.parent.mkdir(parents=True, exist_ok=True)
        args.expect.write_text("\n".join(sorted(kept + passing)) + "\n")
        print(f"updated {args.expect}: {len(passing)} mode/test passes for {', '.join(arches)}")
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
