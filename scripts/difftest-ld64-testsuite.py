#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run Apple's ld64 suite natively, or adapted fixtures on Linux.

    uv run --script scripts/difftest-ld64-testsuite.py WORK [--arch arm64,x86_64]
        [--mode auto|native|cross] [--reference PATH] [--test GLOB ...]
        [--expect FILE [--update]]

Auto mode uses the native suite on macOS and difftest-ld64-cross.py on
Linux. Cross mode uses pinned LLD and bounded Unicorn execution of an
explicit SDK-free subset; its passes are adapted fixture checks, not
Apple Makefile or native dyld acceptance. Cross gates must be kept separate.

Pins ld64-951.9. Each Makefile runs in a fresh private copy, first with
Apple's installed linker and then Bald. Compiler links use --ld-path and
direct links use LD; both go through a traced shim. A PASS without a linker
invocation is UNTESTED. Only reference-passing cases become findings or
gate entries. Missing private Apple tools, unsupported architectures and
obsolete SDK assumptions remain visible as reference failures.

Uses the public macOS SDK, clang, clang++, as, and otool from xcrun. No
Apple linker build or internal SDK is needed. Defaults to the host arch;
--arch arm64,x86_64 runs both, with runtime availability judged by the
reference. --report-only records the initial compatibility survey without
failing on gaps; use --expect FILE --update to establish a pass gate.
Full per-case logs, invocation traces, source identity and results stay in WORK.
"""

import argparse
import fnmatch
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from upstream_testsuite import arguments, checkout, identity, linker_shim, report, run, snapshot, validate

REPOSITORY = "https://github.com/apple-oss-distributions/ld64.git"
REVISION = "ld64-951.9"


def verdict(output, returncode, links):
    # Helpers may print several PASS lines, followed by a failing check.
    if returncode == 124:
        return "TIMEOUT"
    if returncode or re.search(r"^\s*FAIL(?:\s|$)", output, re.MULTILINE):
        return "FAIL"
    if not re.search(r"^\s*PASS(?:\s|$)", output, re.MULTILINE) or not links:
        return "UNTESTED"
    return "PASS"


def xcrun(*args):
    return subprocess.check_output(["xcrun", "--sdk", "macosx", *args], text=True).strip()


def make_options(arch, shim, tools):
    common = ["-arch", arch, "-mmacosx-version-min=11.0", "-isysroot", tools["sdk"]]
    options = [f"ARCH={arch}", "VALID_ARCHS=arm64 x86_64", "PLATFORM=macos", "SDK=macosx",
            f"OSX_SDK={tools['sdk']}", f"LD={shlex.quote(str(shim))}",
            f"LD_PATH={shim.parent}",
            "LDFLAGS=" + shlex.join(["-syslibroot", tools["sdk"]]),
            "LD_SYSROOT=" + shlex.join(["-syslibroot", tools["sdk"]]),
            "CC=" + shlex.join([tools["clang"], f"--ld-path={shim}", *common]),
            "CXX=" + shlex.join([tools["clang++"], f"--ld-path={shim}", *common]),
            "AS=" + shlex.join([tools["as"], "-arch", arch]),
            "OTOOL=" + shlex.quote(tools["otool"])]
    for variable, tool in (("OBJDUMP", "objdump"), ("SIZE", "size"),
                           ("OBJECTDUMP", "ObjectDump"), ("MACHOCHECK", "machocheck"),
                           ("OBJCIMAGEINFO", "objcimageinfo"), ("UNWINDDUMP", "unwinddump"),
                           ("REBASE", "rebase"), ("DYLDINFO", "dyldinfo")):
        if tool in tools:
            options.append(f"{variable}={shlex.quote(tools[tool])}")
    return options


def check(source, work, side, linker, arches, patterns, tools, timeout):
    results = {}
    cases = sorted((source / "unit-tests/test-cases").glob("*/Makefile"))
    cases = [case for case in cases if not patterns or any(
        fnmatch.fnmatchcase(case.parent.name, pattern) for pattern in patterns)]
    if not cases:
        raise SystemExit("no ld64 test cases selected")
    for arch in arches:
        for makefile in cases:
            name = makefile.parent.name
            directory = work / side / arch / name
            if directory.exists():
                shutil.rmtree(directory)
            units = directory / "unit-tests"
            for part in ("include", "bin"):
                shutil.copytree(source / "unit-tests" / part, units / part)
            case = units / "test-cases" / name
            shutil.copytree(makefile.parent, case)
            trace = directory / "links.jsonl"
            shim = linker_shim(directory / "linker", linker, trace)
            env = dict(os.environ, PATH=f"{shim.parent}{os.pathsep}{os.environ['PATH']}", BALD_CACHE="0")
            for variable in ("BUILT_PRODUCTS_DIR", "GCC_EXEC_PREFIX", "COMPILER_PATH",
                             "RC_TRACE_DYLIBS", "RC_TRACE_ARCHIVES", "LD_TRACE_DYLIBS", "LD_TRACE_ARCHIVES"):
                env.pop(variable, None)
            log = directory / "make.log"
            code = run(["make", *make_options(arch, shim, tools)], case, log, env=env, timeout=timeout)
            links = len(trace.read_text().splitlines()) if trace.exists() else 0
            status = verdict(log.read_text(errors="replace"), code, links)
            results[f"{arch}/{name}"] = {"status": status, "returncode": code, "links": links,
                                        "log": str(log.relative_to(work))}
            print(f"{side} {arch}/{name}: {status}", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--revision", default=REVISION)
    parser.add_argument("--mode", choices=("auto", "native", "cross"), default="auto")
    parser.add_argument("--assertions-expect", type=Path, help="cross-mode Bald assertion gate")
    parser.add_argument("--reference", type=Path, help="native: Apple ld; cross: LLD (defaults follow mode)")
    parser.add_argument("--tools-dir", type=Path, help="optional built Apple helpers (machocheck, ObjectDump, unwinddump)")
    parser.add_argument("--arch", help="native: host arch; cross: arm64,x86_64")
    parser.add_argument("--test", action="append", default=[], help="test directory glob; repeatable")
    parser.add_argument("--timeout", type=int, default=60, help="seconds per case")
    args = parser.parse_args()
    validate(args, parser)
    mode = args.mode if args.mode != "auto" else ("native" if sys.platform == "darwin" else "cross")
    if mode != "cross" and args.assertions_expect:
        parser.error("--assertions-expect applies to cross mode only")
    if mode == "cross":
        if args.tools_dir:
            parser.error("--tools-dir applies to native mode only")
        command = ["uv", "run", "--managed-python", "--script",
                   str(Path(__file__).with_name("difftest-ld64-cross.py")), str(args.work),
                   "--bald", str(args.bald), "--revision", args.revision, "--timeout", str(args.timeout)]
        for option in ("source", "reference", "arch", "expect", "assertions_expect"):
            value = getattr(args, option)
            if value is not None:
                command.extend(["--" + option.replace("_", "-"), str(value)])
        for pattern in args.test:
            command.extend(["--test", pattern])
        for option in ("update", "report_only"):
            if getattr(args, option):
                command.append("--" + option.replace("_", "-"))
        return subprocess.call(command)
    if sys.platform != "darwin":
        parser.error("native Apple ld64 tests require macOS; use --mode cross on Linux")
    arches = (args.arch or platform.machine()).split(",")
    if not arches or any(arch not in ("arm64", "x86_64") for arch in arches):
        parser.error("--arch must contain arm64 and/or x86_64")
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = snapshot(args.bald, work / "bald-under-test")
    reference = snapshot(args.reference or Path(xcrun("--find", "ld")), work / "apple-ld")
    tools = {tool: xcrun("--find", tool) for tool in ("clang", "clang++", "as", "otool", "objdump", "size")}
    tools["sdk"] = xcrun("--show-sdk-path")
    if args.tools_dir:
        if not args.tools_dir.is_dir():
            parser.error(f"helper directory missing: {args.tools_dir}")
        for tool in ("ObjectDump", "machocheck", "objcimageinfo", "unwinddump", "rebase", "dyldinfo"):
            binary = (args.tools_dir / tool).resolve()
            if binary.is_file() and os.access(binary, os.X_OK):
                tools[tool] = str(binary)
    source, revision = checkout(work, REPOSITORY, args.revision, args.source)
    baseline = check(source, work, "reference", reference, arches, args.test, tools, args.timeout)
    candidate = check(source, work, "bald", bald, arches, args.test, tools, args.timeout)
    metadata = {"suite": "Apple ld64", "revision": revision, "tag": args.revision,
                "bald_binary": identity(bald), "reference_binary": identity(reference),
                "arches": arches, "tools": tools, "tests": args.test,
                "reference": str(args.reference or xcrun("--find", "ld"))}
    return report(work, baseline, candidate, metadata, args)


if __name__ == "__main__":
    sys.exit(main())
