#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check standalone format binaries against the universal linker."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
PIPELINES = {
    "bald-elf": "bald-elf-driver",
    "bald-macho": "bald-macho-driver",
    "bald-pe": "bald-pe-driver",
    "bald-wasm": "bald-wasm-frontend",
}
ENVIRONMENT = {
    **os.environ,
    "BALD_CACHE": "0",
    "BALD_THREADS": "2",
    "DEBUGINFOD_URLS": "",
}


def binary(directory, name):
    return directory / (name + (".exe" if os.name == "nt" else ""))


def run(command, *, success=True):
    result = subprocess.run(
        list(map(str, command)),
        cwd=ROOT,
        env=ENVIRONMENT,
        text=True,
        capture_output=True,
        timeout=120,
    )
    if (result.returncode == 0) != success:
        raise AssertionError(
            f"{command}: exit {result.returncode}\n{result.stdout}{result.stderr}"
        )
    return result


def dependency_names(package):
    tree = run([
        "cargo", "tree", "--locked", "-p", package, "-e", "normal",
        "--prefix", "none", "--format", "{p}",
    ]).stdout
    return {line.split()[0] for line in tree.splitlines()}


def check_dependencies():
    for name, pipeline in PIPELINES.items():
        names = dependency_names(name)
        linked = names.intersection(PIPELINES.values())
        assert linked == {pipeline}, f"{name} links unexpected pipelines: {linked}"
        assert "bald" not in names, f"{name} depends on universal bald"
        print(f"PASS: {name} dependency isolation", flush=True)
    executables = {"bald", "bald-lto-build", *PIPELINES}
    for package in sorted(executables):
        library = package + "-lib"
        cli = dependency_names(library).intersection(executables)
        assert not cli, f"{library} depends on command-line packages: {cli}"
        print(f"PASS: {library} has no command-line package dependencies", flush=True)


def check_equivalence(directory, package, objects, flags, output):
    arguments = [*flags, *objects, "-o", output]
    run([binary(directory, "bald"), *arguments])
    expected = output.read_bytes()
    output.unlink()
    run([binary(directory, package), *arguments])
    actual = output.read_bytes()
    assert actual == expected, f"{package}: output differs from universal bald"
    # Response files must follow the same path as direct arguments.
    output.unlink()
    response = output.with_suffix(".rsp")
    response.write_text("\n".join(json.dumps(str(argument)) for argument in arguments) + "\n")
    run([binary(directory, package), "@" + str(response)])
    assert output.read_bytes() == expected, f"{package}: response-file output differs"
    print(f"PASS: {package} direct and response-file output", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing all five binaries")
    arguments = parser.parse_args()
    directory = arguments.directory.resolve()
    clang = shutil.which("clang")
    if clang is None:
        raise SystemExit("clang is required for the format-binary gate")
    for name in ["bald", *PIPELINES]:
        assert binary(directory, name).is_file(), f"missing binary: {binary(directory, name)}"
        summary = run([binary(directory, name), "--help"]).stdout
        detailed = run([binary(directory, name), "--help-all"]).stdout
        version = run([binary(directory, name), "--version"]).stdout
        title = summary.splitlines()[0]
        assert title.startswith(f"{name} "), title
        if name == "bald-wasm":
            assert detailed == summary, "bald-wasm --help-all differs from --help"
        if name in ["bald-macho", "bald-pe"]:
            option = "-platform_version" if name == "bald-macho" else "/machine:"
            assert option in summary and option in detailed, f"{name}: missing {option} in help"
            assert "elf64-x86-64" not in detailed, f"{name}: ELF targets leaked into help"
            assert version.startswith(f"{name} "), version
    for flavor in ["darwin", "link", "wasm"]:
        version = run([binary(directory, "bald"), "-flavor", flavor, "--version"]).stdout
        assert "LLD" in version, f"{flavor}: missing compatibility version: {version}"
    check_dependencies()
    with tempfile.TemporaryDirectory(prefix="bald-format-binaries-") as temporary:
        root = Path(temporary)
        source = root / "entry.c"
        source.write_text("int value=42; int entry(void){return value;}\n")
        cases = [
            ("bald-elf", "x86_64-unknown-linux-gnu", ["--no-fork", "-e", "entry"]),
            (
                "bald-macho", "x86_64-apple-macos11.0",
                ["--no-fork", "-static", "-e", "_entry", "-arch", "x86_64",
                 "-platform_version", "macos", "11.0", "11.0"],
            ),
            ("bald-pe", "x86_64-pc-windows-msvc", ["--no-fork", "-e", "entry"]),
            ("bald-wasm", "wasm32-unknown-unknown", ["--no-entry", "--export=entry"]),
        ]
        objects = {}
        for package, target, flags in cases:
            obj = root / f"{package}.o"
            run([clang, "--target=" + target, "-c", "-O1", "-fno-stack-protector", source, "-o", obj])
            objects[package] = obj
            output = root / package
            check_equivalence(directory, package, [obj], flags, output)
            if package != "bald-wasm":
                dependency_file = root / f"{package}.d"
                run([binary(directory, package), *flags, obj, "--dependency-file", dependency_file, "-o", output])
                assert str(obj) in dependency_file.read_text(), f"{package}: missing dependency"
        for package in ["bald-elf", "bald-macho", "bald-pe"]:
            for other, obj in objects.items():
                if other == package:
                    continue
                output = root / "preserve-existing-output"
                output.write_bytes(b"previous output")
                failure = run([binary(directory, package), "--no-fork", obj, "-o", output], success=False)
                assert "this executable links" in failure.stderr, failure.stderr
                assert output.read_bytes() == b"previous output", f"{package}: damaged previous output"
            failure = run([binary(directory, package), "-mwasm32", "--no-entry"], success=False)
            assert "use bald-wasm" in failure.stderr, failure.stderr
            print(f"PASS: {package} rejects other formats and preserves outputs", flush=True)
        # A real Linux executable also exercises process startup and quick exit.
        assembly = root / "start.s"
        assembly.write_text(".text\n.globl _start\n_start:\n mov $42, %edi\n mov $60, %eax\n syscall\n")
        obj = root / "start.o"
        run([clang, "--target=x86_64-unknown-linux-gnu", "-c", assembly, "-o", obj])
        output = root / "program"
        check_equivalence(directory, "bald-elf", [obj], ["--no-fork", "--quick-exit"], output)
        if platform.system() == "Linux" and platform.machine() == "x86_64":
            result = subprocess.run([output], env=ENVIRONMENT, timeout=10)
            assert result.returncode == 42, f"ELF executable returned {result.returncode}"
            print("PASS: standalone ELF executable returns 42", flush=True)


if __name__ == "__main__":
    main()
