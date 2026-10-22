#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Run adapted Apple ld64 source fixtures on Linux, with LLD and Unicorn.

This checks an explicit SDK-free subset of ld64-951.9 using LLVM cross
compilation, independent Mach-O assertions and execution of self-contained
functions. It does not run Apple's original Makefiles or replace native
dyld/SDK acceptance. Unadapted cases stay visible as SKIP with a reason.
The reference is pinned ld64.lld, not Apple's linker. Both architectures
run by default. The comparison gate tracks shared passes; the optional Bald
assertion gate also protects fixes in cases where LLD fails Apple's assertion.

    uv run --script scripts/difftest-ld64-cross.py WORK --bald PATH
        [--source CHECKOUT] [--arch arm64,x86_64] [--test GLOB ...]
        [--expect FILE [--update]] [--assertions-expect FILE] [--report-only]
"""

import argparse
import fnmatch
import json
import shutil
import subprocess
import sys
from pathlib import Path

import unicorn

from ld64_cross_cases import CASES, VARIANTS
from ld64_cross_support import Fixture, Recipe
from reference_lld import reference_lld
from script_support import sha256_file
from upstream_testsuite import arguments, checkout, identity, report, snapshot, validate

REPOSITORY = "https://github.com/apple-oss-distributions/ld64.git"
REVISION = "ld64-951.9"


def skip_reason(name, arch):
    if name == "large-bss" and arch != "x86_64":
        return "upstream assembly has no arm64 test body"
    if any(term in name for term in ("objc", "cfstring", "framework", "tlv", "dtrace", "kext")):
        return "requires Apple runtime/SDK or platform services; no cross recipe"
    if name.startswith("lto-") or name == "llvm-integration":
        return "upstream LTO toolchain/SDK recipe not adapted"
    return "original Makefile/helper assertions not yet adapted; requires native suite"


def check(source, work, bald, reference, arches, patterns, timeout=30):
    baseline, candidate, fixtures = {}, {}, {}
    names = sorted(path.parent.name for path in (source / "unit-tests/test-cases").glob("*/Makefile"))
    names = [name for name in names if not patterns or any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)]
    if not names:
        raise SystemExit("no upstream ld64 cases selected")
    for arch in arches:
        for name in names:
            key = f"{arch}/{name}"
            if name not in CASES or (name == "large-bss" and arch != "x86_64"):
                baseline[key] = {"status": "SKIP", "reason": skip_reason(name, arch)}
                candidate[key] = dict(baseline[key])
                continue
            directory = work / "cases" / arch / name
            if directory.exists():
                shutil.rmtree(directory)
            directory.mkdir(parents=True)
            fixture = Fixture(source / "unit-tests/test-cases" / name, directory, arch, timeout)
            fixtures[key] = {"input_sha256": fixture.inputs, "adaptations": fixture.adaptations,
                             "assertions": CASES[name].__doc__}
            for variant in VARIANTS.get(name, ("default",)):
                test_key = key + "/" + variant
                for side, linker, results in (("reference", reference, baseline), ("bald", bald, candidate)):
                    output = directory / variant / side
                    output.mkdir(parents=True)
                    recipe = Recipe(fixture, output, linker, reference=side == "reference", variant=variant)
                    try:
                        CASES[name](recipe)
                        if not recipe.links:
                            raise RuntimeError("adapted case did not invoke the linker")
                        result = {"status": "PASS"}
                    except subprocess.TimeoutExpired as error:
                        result = {"status": "TIMEOUT", "detail": str(error)}
                    except (AssertionError, RuntimeError, KeyError, ValueError, StopIteration, unicorn.UcError) as error:
                        result = {"status": "FAIL", "detail": str(error)}
                    result.update(recipe.record())
                    result["log"] = str(recipe.log.relative_to(work))
                    results[test_key] = result
                    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
                    print(f"{side} {test_key}: {result['status']} ({recipe.links} links, {recipe.runs} executions)", flush=True)
            fixtures[key]["object_sha256"] = {path.name: sha256_file(path) for path in fixture.cache.values()}
    return baseline, candidate, fixtures


def assertion_gate(work, candidate, expected=None, update=False):
    passes = {name for name, value in candidate.items() if value["status"] == "PASS"}
    output = "".join(name + "\n" for name in sorted(passes))
    (work / "bald-assertions.txt").write_text(output)
    if expected is None:
        return 0
    if update:
        if not passes:
            raise SystemExit("refusing an empty assertion gate")
        expected.write_text(output)
    else:
        lost = set(expected.read_text().splitlines()) - passes
        if lost:
            print("lost Bald assertions: " + ", ".join(sorted(lost)), file=sys.stderr)
            return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--revision", default=REVISION)
    parser.add_argument("--assertions-expect", type=Path,
                        help="additional Bald assertion pass gate, including cases LLD fails")
    parser.add_argument("--reference", type=Path, help="LLD Mach-O driver (default: pinned ld64.lld)")
    parser.add_argument("--arch", default="arm64,x86_64")
    parser.add_argument("--test", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=30, help="seconds per compiler/linker command")
    args = parser.parse_args()
    validate(args, parser)
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    arches = args.arch.split(",")
    if not arches or any(arch not in ("arm64", "x86_64") for arch in arches):
        parser.error("--arch must contain arm64 and/or x86_64")
    for tool in ("clang", "llvm-ar", "llvm-nm"):
        if not shutil.which(tool):
            parser.error(f"{tool} is required")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    bald = snapshot(args.bald, work / "bald-under-test")
    (work / "reference-bin").mkdir(exist_ok=True)
    # rust-lld loads its Rust LLVM library relative to its real executable.
    # A copied binary loses that runtime. Keep the toolchain path and detect
    # any replacement during the run using its content hash.
    actual_reference = (args.reference or Path(reference_lld("ld64.lld"))).resolve()
    reference = work / "reference-bin/ld64.lld"
    reference.unlink(missing_ok=True)
    reference.symlink_to(actual_reference)
    reference_identity = identity(reference)
    reference_version = subprocess.check_output([str(reference), "--version"], text=True).strip()
    source, revision = checkout(work, REPOSITORY, args.revision, args.source)
    baseline, candidate, fixtures = check(source, work, bald, reference, arches, args.test, args.timeout)
    if identity(reference) != reference_identity:
        raise SystemExit("reference linker changed during the run; comparison is invalid")
    metadata = {"suite": "Apple ld64 adapted cross fixtures", "mode": "cross",
                "reference_kind": "LLD, not Apple ld", "native_acceptance": False,
                "revision": revision, "tag": args.revision, "arches": arches,
                "command_timeout_seconds": args.timeout, "test_selection": args.test,
                "bald_binary": identity(bald), "reference_binary": reference_identity,
                "reference_version": reference_version,
                "compiler": subprocess.check_output(["clang", "--version"], text=True).splitlines()[0],
                "emulator": f"Unicorn {unicorn.__version__}", "fixtures": fixtures,
                "runner_sha256": {name: sha256_file(Path(__file__).with_name(name)) for name in (
                    "difftest-ld64-cross.py", "ld64_cross_support.py", "ld64_cross_cases.py",
                    "test-incremental-fallbacks.py")},
                "adaptations": ["freestanding compilation, -fcommon, no stack protector",
                                "assembly preprocessed for upstream architecture conditionals",
                                "direct SDK-free links with classic fixups and no page-zero mapping",
                                "minimal libSystem text stub satisfies platform metadata; no runtime implementation",
                                "bounded entry-function execution without dyld, constructors or OS services"]}
    (work / "assertion-findings.tsv").write_text("".join(
        f"{name}\t{value['status']}\tLLD={baseline[name]['status']}\t{value.get('detail', '').replace(chr(10), ' ')}\n"
        for name, value in sorted(candidate.items()) if value["status"] in ("FAIL", "TIMEOUT")))
    result = report(work, baseline, candidate, metadata, args)
    gate_result = assertion_gate(work, candidate, args.assertions_expect, args.update)
    return result or gate_result


if __name__ == "__main__":
    sys.exit(main())
