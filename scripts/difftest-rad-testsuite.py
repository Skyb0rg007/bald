#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run RAD Linker's original PE/COFF torture tests with RAD and Bald.

    uv run --script scripts/difftest-rad-testsuite.py WORK [--report-only]
        [--source CHECKOUT] [--reference PATH] [--test GLOB ...]
        [--expect FILE [--update]] [--check-pe-compatibility]

Pins the upstream commit following v0.9.29-alpha. Builds radlink, radbin and torture in a fresh private
clone, without editing tests or assertions. Each case runs in its own process
and fresh artifact directory. The original runner's -linker option selects
the linker; -verbose supplies the invocation trace, including negative links.
Internal unit tests without a linker invocation are UNTESTED, never passes.
Reference failures, inactive platform tests and missing SDK/test-data inputs
remain visible. Only shared passes enter the regression gate.

Windows needs a Visual Studio developer environment (cl/Windows SDK) and
standalone clang, lld-link and llvm-rc on PATH. Linux needs clang, pkg-config,
libfreetype-dev, libx11-dev, libxext-dev, libxfixes-dev, libxrandr-dev, libgl-dev and libegl-dev. Linux runs
the upstream Linux-enabled structural tests, not Windows loader acceptance.
No private test-data download is attempted. --reference can select another
native PE linker, such as lld-link or MSVC link; it defaults to the built RAD.
"""

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from upstream_testsuite import arguments, checkout, identity, report, run, snapshot, validate

REPOSITORY = "https://github.com/EpicGames/raddebugger.git"
REVISION = "5b0d5f67a46af5fffa52322e95a116dabf393103"
EXE = ".exe" if os.name == "nt" else ""
DECLARATION = re.compile(r"^(?:TEST|SKIP)\((\w+)\)", re.MULTILINE)
STATUS = re.compile(r"\x1b\[(?:31|32|33)m(PASS|FAIL|CRASH|SKIP)\x1b\[0m")


def flush_windows_test_listing(tree):
    source = tree / "src/torture/torture.c"
    text = source.read_bytes()
    exit_line = b"      abort_self(0);"
    if text.count(exit_line) != 1:
        raise SystemExit("pinned RAD test-list exit has changed")
    newline = b"\r\n" if b"\r\n" in text else b"\n"
    # The upstream exit skips flushing redirected stdout on Windows.
    source.write_bytes(text.replace(exit_line, b"      fflush(stdout);" + newline + exit_line))


def remove_writable(function, path, _error):
    # Git keeps its object files read-only, which Windows refuses to delete.
    os.chmod(path, 0o700)
    function(path)


def build(source, work, timeout):
    tree = work / "build-tree"
    if tree.exists():
        shutil.rmtree(tree, onexc=remove_writable)
    subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--shared",
                    str(source), str(tree)], check=True)
    if os.name == "nt":
        flush_windows_test_listing(tree)
    # Upstream metagen can rewrite generated files. Never build in --source.
    command = (["cmd", "/d", "/c", "build.bat", "meta", "clang", "debug"] if os.name == "nt"
               else ["bash", "build.sh", "clang", "debug"])
    command += ["radlink", "radbin", "torture"]
    code = run(command, tree, work / "build.log", timeout=timeout)
    (work / "build.json").write_text(json.dumps({"command": command, "returncode": code}, indent=2) + "\n")
    if code:
        raise SystemExit(f"RAD suite build failed ({code}); inspect {work / 'build.log'}")
    for name in ("radlink", "radbin", "torture"):
        if not (tree / "build" / (name + EXE)).is_file():
            raise SystemExit(f"RAD build did not produce {name}{EXE}; inspect {work / 'build.log'}")
    return tree


def cases(source, patterns):
    names = sorted(set(DECLARATION.findall((source / "src/linker/tests/linker_tests.c").read_text())))
    selected = [name for name in names if not patterns or any(
        fnmatch.fnmatchcase(name, pattern) or fnmatch.fnmatchcase("linker/" + name, pattern)
        for pattern in patterns)]
    if not selected:
        raise SystemExit("no upstream RAD linker tests selected")
    return selected


def invocations(output, linker):
    """Read torture's verbose records, keeping only the selected executable."""
    records = []
    for command, cwd, code in re.findall(
            r"^  CMDL: ([^\n]*)\n  WDIR: ([^\n]*)\n  Exit: (\d+)\n", output, re.MULTILINE):
        if command == str(linker) or command.startswith(str(linker) + " "):
            records.append({"command": command, "cwd": cwd, "returncode": int(code)})
    return records


def verdict(output, code, name, links):
    if code == 124:
        return "TIMEOUT"
    wine_crash = code and re.search(r"^wine: Unhandled (?:exception|page fault)", output, re.IGNORECASE | re.MULTILINE)
    if wine_crash or code < 0 or "A fatal signal was received:" in output or "--- Fatal Exception ---" in output:
        return "CRASH"
    statuses = STATUS.findall(output)
    if "CRASH" in statuses:
        return "CRASH"
    if code or "FAIL" in statuses:
        return "FAIL"
    # A zero exit or a summary is insufficient: require exactly this case's
    # progress record and one terminal status from the pinned upstream runner.
    header = rf"^\[1/1\] linker\s*/ {re.escape(name)} \.{{10,}} "
    if not re.search(header, output, re.MULTILINE) or len(statuses) != 1:
        return "MISSING"
    if statuses[0] == "SKIP":
        return "SKIP"
    return "PASS" if links else "UNTESTED"


def check(tree, work, side, linker, names, available, timeout, tools, *,
          runner=None, guest_path=str, env=None):
    runner = runner or [tree / "build" / ("torture" + EXE)]
    environment = dict(os.environ if env is None else env, BALD_CACHE="0")
    linker_arg = guest_path(linker)
    results = {}
    for name in names:
        key = "linker/" + name
        if name not in available:
            results[key] = {"status": "SKIP", "reason": "not registered in the upstream build on this platform"}
            continue
        directory = work / side / name
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir(parents=True)
        artifacts = directory / "artifacts"
        command = [*runner, "-verbose", f"-linker:{linker_arg}",
                   f"-out:{guest_path(artifacts)}", *[f"-{name}:{path}" for name, path in tools.items()], key]
        log = directory / "torture.log"
        code = run(command, tree / "build", log, env=environment, timeout=timeout)
        output = log.read_text(errors="replace")
        trace = invocations(output, linker_arg)
        (directory / "links.json").write_text(json.dumps(trace, indent=2) + "\n")
        result = {"status": verdict(output, code, name, len(trace)), "returncode": code,
                  "links": len(trace), "log": str(log.relative_to(work)),
                  "command": [str(arg) for arg in command]}
        results[key] = result
        (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(f"{side} {key}: {result['status']} ({len(trace)} links)", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.set_defaults(bald=Path(__file__).resolve().parent.parent / ("target/release/bald" + EXE))
    parser.add_argument("--reference", type=Path, help="native PE linker; default: built RAD")
    parser.add_argument("--test", action="append", default=[], help="case name glob; repeatable")
    parser.add_argument("--check-pe-compatibility", action="store_true",
                        help="check the PE behavior of fixtures with divergent RAD expectations")
    parser.add_argument("--check-windows-results", action="store_true",
                        help="require a pass or a verified Windows outcome for every selected case")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per test process")
    parser.add_argument("--build-timeout", type=int, default=1800)
    args = parser.parse_args()
    validate(args, parser)
    if sys.platform not in ("win32", "linux"):
        parser.error("RAD's upstream build requires Windows or Linux")
    if args.timeout < 1 or args.build_timeout < 1:
        parser.error("timeouts must be positive")
    if not shutil.which("clang"):
        parser.error("clang is required to build the upstream suite")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    # Keep driver names: RAD's assertions distinguish radlink, lld-link and link.
    (work / "candidate-bin").mkdir(exist_ok=True)
    bald = snapshot(args.bald, work / "candidate-bin" / ("bald" + EXE))
    source, revision = checkout(work, REPOSITORY, REVISION, args.source)
    names = cases(source, args.test)
    tree = build(source, work, args.build_timeout)
    reference = args.reference.absolute() if args.reference else tree / "build" / ("radlink" + EXE)
    if not reference.is_file():
        parser.error(f"reference executable missing: {reference}")
    # Keep external references in place: rust-lld can need a relative LLVM DLL.
    reference_identity = identity(reference)
    tools = {name: str(Path(path).resolve()) for name in ("clang", "cl")
             if (path := shutil.which(name))}
    listing = subprocess.run([tree / "build" / ("torture" + EXE), "-list"],
                             cwd=tree / "build", capture_output=True, text=True, timeout=args.timeout, check=True)
    (work / "test-list.log").write_text(listing.stderr + listing.stdout)
    available = {line.strip() for line in listing.stdout.splitlines() if re.fullmatch(r"\s*\w+\s*", line)}
    if not available.intersection(names):
        raise SystemExit("upstream runner registered none of the selected linker tests")
    baseline = check(tree, work, "reference", reference, names, available, args.timeout, tools)
    candidate = check(tree, work, "bald", bald, names, available, args.timeout, tools)
    if identity(reference) != reference_identity:
        raise SystemExit("reference binary changed during the run")
    metadata = {"suite": "RAD Linker torture", "revision": revision,
                "platform": sys.platform, "tests": args.test, "tools": tools,
                "bald_binary": identity(bald), "reference_binary": reference_identity,
                "runner_binary": identity(tree / "build" / ("torture" + EXE)),
                "source": str(source), "assertion_edits": [],
                "runner_edits": ["flush redirected test list"] if os.name == "nt" else [],
                "trace": "upstream torture -verbose CMDL/WDIR/Exit records"}
    status = report(work, baseline, candidate, metadata, args)
    if args.check_pe_compatibility or args.check_windows_results:
        from rad_pe_compatibility import CASES, check as check_pe

        selected = CASES.keys() & set(names)
        runnable = {
            name for name in selected
            if baseline["linker/" + name]["status"] == "PASS"
            and candidate["linker/" + name]["status"] in ("PASS", "FAIL")
        }
        for name in sorted(selected - runnable):
            print(f"PE compatibility fixture did not complete: {name}", flush=True)
            status = 1
        if runnable:
            pe_status = check_pe(work, bald, runnable, args.timeout,
                                 dict(os.environ, BALD_CACHE="0"))
            status = status or pe_status
    if args.check_windows_results:
        from rad_windows_results import check as check_windows

        windows_status = check_windows(work, names, baseline, candidate, bald, args.timeout,
                                       dict(os.environ, BALD_CACHE="0"))
        status = status or windows_status
    return status


if __name__ == "__main__":
    sys.exit(main())
