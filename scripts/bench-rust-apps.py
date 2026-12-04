#!/usr/bin/env python3
"""Capture two large Rust application links for bench-scorecard.py.

* zed-debug: Zed's dev-profile executable. Ten thousand codegen units, two
  million GOT references from rustc's default `-Z plt=no`, and debug info.
* bevy-dylib: Bevy's `dynamic_linking` dylib, which exports every symbol of
  the engine (800k names in a 200 MB version script) and links a rustc
  `symbols.o` that references each of them.

`capture` checks out the pinned revision, builds it through an `ld.lld`
shim that records the app's final link (rustc deletes that link's
temporary inputs afterwards, so the shim hard-links every file the link
names), and leaves `link-*/link.json` in the work directory. `save` replays
the record with Wild's WILD_SAVE_BASE into a self-contained `run-with` tree.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

import bench_env


@dataclasses.dataclass(frozen=True)
class App:
    repository: str
    revision: str
    build: tuple[str, ...]
    # The final link's output file name.
    output: str
    # Zed pins its own toolchain; Bevy builds with Bald's.
    toolchain: str | None


APPS = {
    "zed-debug": App(
        "https://github.com/zed-industries/zed", "f6b2faf8e992b85ded26be61797fd3e86beacaf8",
        ("cargo", "build", "--locked", "-p", "zed"), "zed", None,
    ),
    "bevy-dylib": App(
        "https://github.com/bevyengine/bevy", "152f2425617fb8b260b4e10a80da6864e2f619a6",
        ("cargo", "build", "--example", "breakout", "--features", "dynamic_linking"),
        "libbevy_dylib.so", "1.100.0",
    ),
}


def expand_response_files(args):
    for arg in args:
        if arg.startswith("@") and Path(arg[1:]).is_file():
            yield from expand_response_files(shlex.split(Path(arg[1:]).read_text()))
        else:
            yield arg


def shim(work_dir: Path, reference: Path, output_name: str, argv: list[str]) -> None:
    """The `ld.lld` shim: record a link whose output is `output_name`, then
    run the reference linker on the original arguments."""
    args = list(expand_response_files(argv))
    if "-o" in args and Path(args[args.index("-o") + 1]).name == output_name:
        output_index = args.index("-o") + 1
        link_dir = Path(tempfile.mkdtemp(prefix="link-", dir=work_dir))
        (link_dir / "inputs").mkdir()
        replay, captured = args.copy(), {}
        for index, arg in enumerate(args):
            if index == output_index:
                continue
            prefix, separator, value = "", "", arg
            if arg.startswith("-"):
                prefix, separator, value = arg.partition("=")
            path = Path(value if separator else arg)
            if not path.is_file():
                continue
            original = path.resolve()
            if original not in captured:
                saved = link_dir / "inputs" / f"{index:05d}-{path.name}"
                try:
                    os.link(original, saved)
                except OSError:
                    shutil.copy2(original, saved)
                captured[original] = saved
            replay[index] = prefix + separator + str(captured[original])
        (link_dir / "link.json").write_text(json.dumps({
            "cwd": os.getcwd(), "output_index": output_index,
            "original_argv": args, "replay_argv": replay,
        }, indent=1) + "\n")
    os.execv(reference, [str(reference), *argv])


def checked(*command, **kwargs) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, **kwargs).stdout.strip()


def capture(args: argparse.Namespace) -> None:
    app = APPS[args.app]
    source = args.work_dir / "source"
    if not source.exists():
        source.mkdir(parents=True)
        subprocess.run(["git", "init", "-q"], cwd=source, check=True)
        subprocess.run(["git", "fetch", "-q", "--depth", "1", app.repository, app.revision], cwd=source, check=True)
        subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=source, check=True)
    bin_dir = args.work_dir / "bin"
    bin_dir.mkdir(exist_ok=True)
    linker, driver = bin_dir / "ld.lld", bin_dir / "cc"
    invoke = shlex.join([sys.executable, str(Path(__file__).resolve()), "shim", str(args.work_dir),
                         str(args.reference), app.output])
    linker.write_text(f'#!/bin/sh\nexec {invoke} "$@"\n')
    driver.write_text(f'#!/bin/sh\nexec {shlex.quote(str(args.cc))} "$@" {shlex.quote(f"--ld-path={linker}")}\n')
    for path in (linker, driver):
        path.chmod(0o755)
    env = dict(os.environ)
    if app.toolchain:
        env["RUSTUP_TOOLCHAIN"] = app.toolchain
    host = next(line.split()[1] for line in checked("rustc", "-vV", cwd=source, env=env).splitlines()
                if line.startswith("host:"))
    env[f"CARGO_TARGET_{host.upper().replace('-', '_')}_LINKER"] = str(driver)
    subprocess.run(app.build, cwd=source, env=env, check=True)
    links = sorted(args.work_dir.glob("link-*/link.json"))
    if not links:
        raise SystemExit(f"{args.app}: the build did not link {app.output}; is it already built?")
    print(links[-1])


def save(args: argparse.Namespace) -> None:
    """Save the captured link as a `run-with` tree with Wild's WILD_SAVE_BASE.
    A dylib's tree also records one exported function its output check resolves."""
    app = APPS[args.app]
    record = json.loads(args.capture.read_text())
    if args.output_dir.exists():
        raise SystemExit(f"{args.output_dir} already exists")
    argv = record["replay_argv"].copy()
    with tempfile.TemporaryDirectory(dir=args.output_dir.parent) as scratch:
        output = Path(scratch) / app.output
        argv[record["output_index"]] = str(output)
        env = dict(bench_env.cold_link_environment(), WILD_SAVE_BASE=f"{scratch}/save")
        subprocess.run([str(args.wild), *argv], cwd=record["cwd"], env=env, check=True)
        saves = sorted(Path(scratch, "save").iterdir())
        if len(saves) != 1 or not (saves[0] / "run-with").is_file():
            raise SystemExit(f"{args.wild} saved {len(saves)} links, expected one run-with")
        export = None
        if app.output.endswith(".so"):
            export = min(
                fields[7] for fields in map(str.split, checked("readelf", "--dyn-syms", "--wide", output).splitlines())
                if len(fields) >= 8 and fields[3] == "FUNC" and fields[4] == "GLOBAL" and fields[6] != "UND"
            )
        saves[0].rename(args.output_dir)
    if export is not None:
        (args.output_dir / "export").write_text(export + "\n")
    # The capture numbered the shared libraries the link names; the output's
    # check loads them under their own names.
    runtime = args.output_dir / "runtime"
    runtime.mkdir()
    for library in sorted(args.output_dir.glob("**/inputs/*.so*")):
        name = library.name.partition("-")[2]
        if name and not (runtime / name).exists():
            (runtime / name).symlink_to(os.path.relpath(library, runtime))
    print(args.output_dir / "run-with")


def absolute_path(value: str) -> Path:
    return Path(value).expanduser().absolute()


def main() -> None:
    if sys.argv[1:2] == ["shim"]:
        shim(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5:])
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("capture", help="build the pinned app and record its final link")
    build.add_argument("--app", choices=APPS, required=True)
    for option in ("--work-dir", "--cc", "--reference"):
        build.add_argument(option, type=absolute_path, required=True)
    keep = commands.add_parser("save", help="save a captured link as a bench-scorecard.py workload")
    keep.add_argument("--app", choices=APPS, required=True)
    for option in ("--capture", "--wild", "--output-dir"):
        keep.add_argument(option, type=absolute_path, required=True)
    args = parser.parse_args()
    if args.command == "capture":
        capture(args)
    else:
        save(args)


if __name__ == "__main__":
    main()
