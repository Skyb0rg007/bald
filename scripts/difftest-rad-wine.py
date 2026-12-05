#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run a pinned RAD Windows torture build with Windows linkers on Linux."""
import argparse
import os
import shutil
import subprocess
from pathlib import Path

from script_support import load_script
from upstream_testsuite import ROOT, arguments, checkout, identity, report, validate

rad = load_script("difftest-rad-testsuite.py", "rad_suite")


def guest_path(path):
    # Wine's standard Z: drive maps the host root.
    return "Z:" + str(path.absolute()).replace("/", "\\")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.set_defaults(bald=ROOT / "target/x86_64-pc-windows-gnu/ci-test/bald-pe.exe")
    parser.add_argument("--wine", default="wine")
    parser.add_argument("--reference", type=Path, required=True, help="Windows radlink.exe")
    parser.add_argument("--cl", type=Path, help="Windows cl.exe or compatible compiler")
    parser.add_argument("--clang", type=Path, help="Windows clang.exe")
    parser.add_argument("--lib-dir", type=Path, action="append", help="ordered Windows library directories")
    parser.add_argument("--test", action="append", default=[], help="case name glob")
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    validate(args, parser)
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    loader = shutil.which(args.wine)
    if not loader:
        parser.error(f"Wine executable missing: {args.wine}")
    wine = Path(loader).absolute()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    source, revision = checkout(work, rad.REPOSITORY, rad.REVISION, args.source)
    if revision != rad.COMMIT:
        parser.error(f"expected upstream commit {rad.COMMIT}")
    torture = source / "build/torture.exe"
    binaries = {"runner": torture, "reference": args.reference, "bald": args.bald}
    compilers = {name: path for name in ("cl", "clang") if (path := getattr(args, name))}
    inputs = binaries | compilers
    for name, path in inputs.items():
        if not path.is_file():
            parser.error(f"{name} executable missing: {path}")
    env = os.environ.copy()
    if args.lib_dir:
        for directory in args.lib_dir:
            if not directory.is_dir():
                parser.error(f"library directory missing: {directory}")
        env["LIB"] = ";".join(map(guest_path, args.lib_dir))
    runner = [wine, torture]
    listing = subprocess.run([*runner, "-list"], cwd=torture.parent, env=env,
                             capture_output=True, text=True, check=True, timeout=args.timeout)
    available = set(listing.stdout.split())
    names = rad.cases(source, args.test)
    if not available.intersection(names):
        parser.error("runner registered none of the selected linker tests")
    identities = {name: identity(path.absolute()) for name, path in inputs.items()}
    toolchain_env = ("LIB", "INCLUDE", "CL", "_CL_", "LINK", "_LINK_")
    metadata = {"suite": "RAD Linker under Wine", "revision": revision,
                "wine": subprocess.check_output([wine, "--version"], text=True).strip(),
                "environment": {name: env[name] for name in toolchain_env if name in env},
                "binaries": identities}
    tools = {name: guest_path(path) for name, path in compilers.items()}
    results = {side: rad.check(source, work, side, binaries[side], names, available,
                               args.timeout, tools, runner=runner, guest_path=guest_path, env=env)
               for side in ("reference", "bald")}
    for name, path in inputs.items():
        if identity(path.absolute()) != identities[name]:
            raise SystemExit(f"{name} binary changed during the run")
    return report(work, results["reference"], results["bald"], metadata, args)


if __name__ == "__main__":
    raise SystemExit(main())
