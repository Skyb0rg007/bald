#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check standalone format binaries against the universal linker."""

import argparse
import itertools
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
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


def check_standalone_replay(directory, name, obj, flags, root):
    root.mkdir()
    run([binary(directory, name), *flags, obj, "-o", "image", "--reproduce=repro.tar"], cwd=root)
    with tarfile.open(root / "repro.tar") as archive:
        archive.extractall(root, filter="data")
    replay = root / "repro"
    executable, *args = shlex.split((replay / "replay.txt").read_text().splitlines()[0])
    flavor = flags[:2] if flags[0] == "--flavor" else []
    assert executable == name and args == [*flavor, "@response.txt"], (executable, args)
    run([binary(directory, executable), *args], cwd=replay)
    assert (root / "image").read_bytes() == (replay / "image").read_bytes(), name
    print(f"PASS: {name} reproducer replays with its standalone binary", flush=True)


def run(command, *, success=True, env=None, cwd=ROOT):
    result = subprocess.run(
        list(map(str, command)),
        cwd=cwd,
        env=ENVIRONMENT if env is None else env,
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
    overrides = ["--cache=0", "--threads=2", "--no-incremental"]
    invalid_defaults = {**ENVIRONMENT, "BALD_CACHE": "on", "BALD_THREADS": "4097", "BALD_INCREMENTAL": "bad"}
    for name in ("bald", package):
        executable = binary(directory, name)
        run([executable, *overrides, *arguments], env=invalid_defaults)
        response.write_text("\n".join(json.dumps(str(argument)) for argument in [*overrides, *arguments]) + "\n")
        run([executable, "@" + str(response)], env=invalid_defaults)
        bad_operand = run([executable, *flags, *objects, "-o", "--threads=2"], success=False,
                          env={**ENVIRONMENT, "BALD_THREADS": "4097"}, cwd=output.parent)
        assert "BALD_THREADS" in bad_operand.stderr, bad_operand.stderr
    print(f"PASS: {package} direct and response-file output", flush=True)


def check_cache_options(directory, package, obj, flags, output):
    first, second = (output.parent / f"{package}-{suffix}.cache" for suffix in ("first", "second"))
    response = output.with_suffix(".cache.rsp")
    expected = output.read_bytes()
    defaults = {**ENVIRONMENT, "BALD_CACHE": str(first)}
    for name in ("bald", package):
        command = [binary(directory, name)]
        arguments = [*flags, obj, "-o", output]
        run([*command, *arguments, "--cache=0", "--cache", "0"], env=defaults)
        assert output.read_bytes() == expected and not first.exists(), name
        for options in [
            ["--cache=0", "--cache", first],
            ["--cache", first, "--cache=0"],
            [f"--cache={first}", f"--cache={second}"],
        ]:
            args = [*arguments, *options]
            response.write_text("\n".join(json.dumps(str(arg)) for arg in args) + "\n")
            for invocation in [args, [f"@{response}"]]:
                result = run([*command, *invocation], success=False, env=defaults)
                assert "error[invalid-invocation]: conflicting --cache values" in result.stderr, result.stderr
                assert output.read_bytes() == expected, (name, options)
                assert not first.exists() and not second.exists(), (name, options)


def check_bfd_response(directory, name, obj, root):
    if os.name == "nt":
        return
    # In a GNU response file a single-quoted backslash stays literal.
    quoted = root / r"literal\object.o"
    shutil.copyfile(obj, quoted)
    output, response = root / "bfd-response.out", root / "bfd-response.rsp"
    command = [binary(directory, name), "-flavor", "ld.bfd"]
    run([*command, "-e", "entry", quoted, "-o", output])
    expected = output.read_bytes()
    output.unlink()
    response.write_text(f"-e entry '{quoted.name}' -o '{output.name}'\n")
    run([*command, "@" + str(response)], cwd=root)
    assert output.read_bytes() == expected, f"{name}: -flavor ld.bfd changed GNU response quoting"


def check_msvc_environment(directory, obj, root):
    env = {**ENVIRONMENT, "LINK": "/DLL", "_LINK_": "/NOENTRY"}
    for name in ("bald", "bald-pe"):
        command = [binary(directory, name)]
        for rsp in (False, True):
            output = root / f"{name}-{rsp}-environment.exe"
            args = ["/entry:entry", "/nodefaultlib", f"/out:{output}", str(obj)]
            if rsp:
                response = output.with_suffix(".rsp")
                response.write_text("\n".join(f'"{arg}"' for arg in args))
                args = ["@" + str(response)]
            run([*command, *args], env=env)
            image = output.read_bytes()
            pe = int.from_bytes(image[60:64], "little")
            assert int.from_bytes(image[pe + 22:pe + 24], "little") & 0x2000, (name, rsp)
            assert int.from_bytes(image[pe + 40:pe + 44], "little") == 0, (name, rsp)

    for name in ("bald", "bald-pe"):
        for flavor in ([], ["--flavor", "lld-link"]):
            work = root / (name + ("-explicit-replay" if flavor else "-automatic-replay"))
            work.mkdir()
            input_var, mode_var = ("_LINK_", "LINK") if flavor else ("LINK", "_LINK_")
            env = {**ENVIRONMENT, input_var: f'"{obj}"', mode_var: "/subsystem:console"}
            run([
                binary(directory, name), *flavor, "/entry:entry", "/nodefaultlib",
                "/out:image.exe", "--reproduce=repro.tar",
            ], cwd=work, env=env)
            with tarfile.open(work / "repro.tar") as archive:
                archive.extractall(work, filter="data")
            replay = work / "repro"
            executable, *args = shlex.split((replay / "replay.txt").read_text().splitlines()[0])
            assert args[-2:] == ["/lldignoreenv", "@response.txt"], args
            run([binary(directory, executable), *args], cwd=replay, env=env)
            assert (work / "image.exe").read_bytes() == (replay / "image.exe").read_bytes()
    print("PASS: MSVC replay uses captured LINK and _LINK_ arguments once", flush=True)


def check_output_format_probes(directory, clang, source, objects, root):
    probes = [
        (objects["bald-elf"], "elf64-x86-64", ["bald", "bald-elf"]),
        (objects["bald-pe"], "pei-x86-64", ["bald", "bald-pe"]),
    ]
    for triple, expected, standalone in [
        ("i686-unknown-linux-gnu", "elf32-i386", "bald-elf"),
        ("i686-pc-windows-msvc", "pei-i386", "bald-pe"),
        ("aarch64-pc-windows-msvc", "pei-aarch64-little", "bald-pe"),
    ]:
        obj = root / (triple + ".o")
        run([clang, "--target=" + triple, "-c", source, "-o", obj])
        probes.append((obj, expected, ["bald", standalone]))
    output = root / "probe-must-not-link"
    for obj, expected, names in probes:
        for name in names:
            result = run([binary(directory, name), "--print-output-format", obj, "-o", output])
            assert result.stdout == expected + "\n", (name, obj, result.stdout)
            assert not output.exists()
    for name in ["bald-macho", "bald-wasm"]:
        result = run([binary(directory, "bald"), "--print-output-format", objects[name]], success=False)
        message = "only available for ELF and PE/COFF" if name == "bald-macho" else "unsupported WebAssembly option"
        assert message in result.stderr, result.stderr
    llvm_ar = shutil.which("llvm-ar")
    if llvm_ar:
        obj, expected, names = probes[-1]
        archive = root / "arm64-pe.lib"
        run([llvm_ar, "rcs", archive, obj])
        for name in names:
            result = run([binary(directory, name), "--print-output-format", archive])
            assert result.stdout == expected + "\n", (name, result.stdout)
    print("PASS: native format probes follow their object inputs", flush=True)


def check_wasm_information(directory, obj, root):
    output = root / "information-must-not-link.wasm"
    for request in ["--help", "--version"]:
        for command in [[binary(directory, "bald")], [binary(directory, "bald"), "--flavor", "wasm-ld"]]:
            expected = run([binary(directory, "bald-wasm"), request]).stdout
            for args in [
                [request, "--no-entry", obj], ["--no-entry", obj, request],
                [request, obj], [request, obj, "--allow-undefined-file=missing-allowlist"],
            ]:
                result = run([*command, *args, "-o", output])
                assert result.stdout == expected, (args, result.stdout)
                assert not output.exists()
            failed = run([*command, request, obj, "--badflag"], success=False)
            assert failed.stdout == expected and "--badflag" in failed.stderr, failed.stderr
    print("PASS: automatic and explicit Wasm informational options agree", flush=True)


def check_gnu_driver_format(directory, obj, root):
    universal, standalone = (binary(directory, name) for name in ("bald", "bald-pe"))
    for flavor in ("ld.bfd", "ld.lld"):
        options = ["--flavor", flavor]
        output = root / f"{flavor}.exe"
        link = ["-e", "entry", "-o", output, obj]
        failed = run([universal, *options, *link], success=False, cwd=root)
        assert "links Elf inputs; detected Coff" in failed.stderr, failed.stderr
        assert not output.exists()
        run([universal, *options, "-m", "i386pep", "--subsystem=console", *link], cwd=root)
        assert output.read_bytes().startswith(b"MZ")
        output.unlink()
        run([standalone, *options, "--subsystem=console", *link], cwd=root)
        assert output.read_bytes().startswith(b"MZ")
        assert "GNU-style PE/COFF" in run([standalone, *options, "--help"]).stdout
        help_text = run([universal, *options, "--help"]).stdout
        assert "a fast ELF linker" in help_text and "detected automatically" not in help_text
    assert run([standalone, "--flavor", "ld.bfd", "--print-output-format"]).stdout.strip() == "pei-x86-64"
    defaults = {**ENVIRONMENT, "LDEMULATION": "i386pep"}
    configured = [universal, "--flavor", "ld.bfd"]
    assert run([*configured, "--print-output-format"], env=defaults).stdout.strip() == "pei-x86-64"
    assert run([*configured, "-m", "elf_x86_64", "--print-output-format"], env=defaults).stdout.strip() == "elf64-x86-64"


def check_quoting_operand(directory, obj, root):
    if os.name == "nt":
        return
    spaced = root / "input with spaces.o"
    shutil.copyfile(obj, spaced)
    rsp = root / "posix-inputs.rsp"
    rsp.write_text(f"'{spaced.name}'\n")
    for name in ("bald", "bald-elf"):
        output = "--rsp-quoting=windows"
        run([binary(directory, name), "-e", "entry", "-o", output, "@" + rsp.name], cwd=root)
        assert (root / output).read_bytes().startswith(b"\x7fELF")
        (root / output).unlink()


def check_time_trace(directory, name, objects, flags, output):
    default = Path(str(output) + ".time-trace.json")
    first, chosen = output.with_name("first-trace.json"), output.with_name("chosen-trace.json")
    command = [binary(directory, name), *flags, *objects, "-o", output, "--no-fork"]
    run(command)
    expected = output.read_bytes()
    for options, destination in [
        (["--time-trace"], default),
        (["--time-trace="], default),
        ([f"--time-trace={first}", "--time-trace"], default),
        ([f"--time-trace={first}", "--time-trace="], default),
        (["--time-trace", f"--time-trace={chosen}"], chosen),
        ([f"--time-trace={first}", f"--time-trace={chosen}"], chosen),
    ]:
        for path in [default, first, chosen]:
            path.unlink(missing_ok=True)
        run([*command, *options])
        assert output.read_bytes() == expected, f"{name}: timing changed the linked output"
        trace = json.loads(destination.read_text())
        assert trace["traceEvents"], f"{name}: missing timing events"
        assert {path for path in [default, first, chosen] if path.exists()} == {destination}, options
    print(f"PASS: {name} timing uses the final destination and preserves output", flush=True)


def check_map_precedence(directory, name, obj, root):
    output, map_file = root / "map-output", root / "retained.map"
    for flavor in ["ld.bfd", "ld.lld"]:
        command = [binary(directory, name), "-flavor", flavor, "--no-fork",
                   "--no-incremental", obj, "-e", "entry", "-o", output]
        expected = run([*command, "--print-map"]).stdout
        assert expected
        for file in [["-Map", str(map_file)], ["--Map", str(map_file)],
                     [f"-Map={map_file}"], [f"--Map={map_file}"]]:
            for file_last in [False, True]:
                options = ["--print-map", *file] if file_last else [*file, "--print-map"]
                map_file.write_text("previous map")
                result = run([*command, *options])
                file_wins = flavor == "ld.bfd" and file_last
                assert result.stdout == ("" if file_wins else expected), (name, flavor, options)
                assert map_file.read_text() == (expected if file_wins else "previous map"), options
        for options in [["--Map=-", "--print-map"], ["--print-map", "--Map=-"],
                        [f"--Map={root / 'missing' / 'map'}", "--print-map"],
                        [f"--Map={obj}", "--print-map"]]:
            assert run([*command, *options]).stdout == expected, options
        # A map destination still behaves the same when the output is cached.
        map_file.write_text("previous map")
        cache = root / f"{name}-{flavor}-map.cache"
        for _ in range(2):
            result = run([*command, f"--cache={cache}", "--print-map", f"--Map={map_file}"])
            assert result.stdout == ("" if flavor == "ld.bfd" else expected)
            assert map_file.read_text() == (expected if flavor == "ld.bfd" else "previous map")
    print(f"PASS: {name} map destinations follow GNU and LLVM precedence without duplicate writes", flush=True)


def check_diagnostic_contracts(directory, objects, root):
    # Driver-specific operand grammars also apply before the parser can
    # produce an early error. Exercise explicit and detected Wasm routes.
    for package, prefix, holders in [
        ("bald-pe", ["-m", "i386pep"], ["--stack", "--output-def", "--file-alignment"]),
        ("bald-wasm", [], ["--export", "--thinlto-cache-dir", "--allow-undefined-file", "-mllvm"]),
    ]:
        routes = [(package, prefix), ("bald", ["-flavor", "wasm"] if package == "bald-wasm" else prefix)]
        if package == "bald-wasm":
            routes.append(("bald", [objects[package]]))
        for name, flags in routes:
            for holder in holders:
                for leading, value, colored in [
                    ([], "--color-diagnostics=always", False),
                    (["--color-diagnostics=always"], "--color-diagnostics=never", True),
                ]:
                    failure = run([binary(directory, name), *flags, *leading, holder, value,
                                   "--obviously-invalid"], success=False, cwd=root)
                    assert ("\x1b[" in failure.stderr) == colored, (name, flags, holder, failure.stderr)
    macho = objects["bald-macho"]
    for name in ["bald", "bald-macho"]:
        base = [binary(directory, name), "-arch", "x86_64", "-dylib", "--no-fork",
                "-platform_version", "macos", "11.0", "11.0", macho, "-o", root / "warnings.dylib"]
        run([*base, "-s", "-w"])
        for flags in [["-s", "-w", "-fatal_warnings"], ["-fatal_warnings", "-w", "-s"]]:
            failure = run([*base, *flags], success=False)
            assert "error: Option `-s' is obsolete" in failure.stderr, failure.stderr
            assert "warning:" not in failure.stderr, failure.stderr
    wasm = objects["bald-wasm"]
    for name in ["bald", "bald-wasm"]:
        for index_only in [[], ["--thinlto-index-only"]]:
            output = root / "fatal-warning.wasm"
            output.write_bytes(b"previous output")
            failure = run([binary(directory, name), "--no-entry", wasm, "--no-fork",
                           "-z", "unknown-diagnostic-test", "--fatal-warnings", *index_only,
                           "-o", output], success=False)
            assert failure.stderr == "bald: error: unknown -z value: unknown-diagnostic-test\n", failure.stderr
            assert output.read_bytes() == b"previous output"
    print("PASS: driver-specific operand color and fatal-warning policies", flush=True)


def check_native_compatibility_operands(directory, obj, root):
    for name in ["bald", "bald-elf"]:
        output = root / "literal-native-output"
        base = [binary(directory, name), "--no-fork", "--no-incremental",
                obj, "-e", "entry", "-o", output]
        run(base)
        expected = output.read_bytes()
        for option in ["--thread-count-initial", "--icf-iterations", "--time-trace-file"]:
            for value in ["--personality=invalid", "--chroot=missing", "-mwasm32", "-mi386pep", "-arch"]:
                run([*base, option, value], cwd=root)
                assert output.read_bytes() == expected, (name, option, value)
                if option == "--time-trace-file":
                    assert json.loads((root / value).read_text())["traceEvents"]
        for options in [["--threads=0x2", "--thread-count=2"],
                        ["--threads=0x2", "--thread-count", "2"]]:
            run([*base, *options])
            assert output.read_bytes() == expected, (name, options)
    print("PASS: native compatibility operands preserve the driver and worker overrides", flush=True)


def check_gnu_pe_operands(directory, obj, root):
    for name, program in itertools.product(["bald", "bald-pe"], ["x86_64-w64-mingw32-ld", "ld"]):
        alias = binary(root / f"{name}-{program}-driver", program)
        alias.parent.mkdir()
        try:
            os.link(binary(directory, name), alias)
        except OSError:
            shutil.copy2(binary(directory, name), alias)
        output = root / "literal-pe-output"
        mode = ["-m", "i386pep"] if program == "ld" else []
        base = [alias, "--no-fork", "--no-incremental", *mode, obj, "-e", "entry", "-o", output]
        run(base)
        expected = output.read_bytes()
        for value in ["-mwasm32", "-mi386pep", "--personality=invalid", "--chroot=missing"]:
            run([*base, "-output-def", value], cwd=root)
            assert output.read_bytes() == expected, (name, value)
            assert (root / value).is_file(), (name, value)
        for option in ["-major-image-version", "-minor-image-version"]:
            for args in [[option, "0"], [option + "=0"]]:
                run([*base, *args], cwd=root)
                assert output.read_bytes() == expected, (name, args)
    print("PASS: GNU PE long-option values cannot change the configured driver", flush=True)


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
        if name in {"bald", "bald-elf"}:
            assert "--flavor NAME" in summary and "--flavor NAME" in detailed
            assert version.startswith("bald LLD ") and "(compatible with GNU linkers)" in version, version
        title = summary.splitlines()[0]
        assert title.startswith(f"{name} "), title
        if name != "bald-wasm":
            failure = run([binary(directory, name)], success=False)
            assert failure.stderr.startswith(f"{name}: error["), failure.stderr
            assert "no input files" in failure.stderr, failure.stderr
        if name == "bald-wasm":
            assert detailed == summary, "bald-wasm --help-all differs from --help"
            assert version.startswith("bald LLD ") and "compatible with GNU linkers" not in version, version
        if name in ["bald-macho", "bald-pe"]:
            option = "-platform_version" if name == "bald-macho" else "/machine:"
            assert option in summary and option in detailed, f"{name}: missing {option} in help"
            assert "elf64-x86-64" not in detailed, f"{name}: ELF targets leaked into help"
            assert version.startswith(f"{name} "), version
            verbose = run([binary(directory, name), "--verbose"], success=False)
            assert "OUTPUT_FORMAT" not in verbose.stdout, verbose.stdout
            assert "no input files" in verbose.stderr, verbose.stderr
        if name == "bald-macho":
            failure = run([binary(directory, name), "--print-output-format"], success=False)
            assert "only available for ELF and PE/COFF" in failure.stderr, failure.stderr
        if name == "bald-pe":
            assert run([binary(directory, name), "--print-output-format"]).stdout == "pei-x86-64\n"
            for machine, output_format in [("x64", "x86-64"), ("x86", "i386"), ("arm64", "aarch64-little")]:
                for flags, prefix in [([], "pei-"), (["-r"], "pe-")]:
                    result = run([binary(directory, name), f"/machine:{machine}", *flags, "--print-output-format"])
                    assert result.stdout == prefix + output_format + "\n", result.stdout
        for variable, value in [
            ("BALD_INCREMENTAL", "bad"), ("BALD_THREADS", "bad"),
            ("BALD_CACHE", ""), ("BALD_LTO_ADAPTER", ""),
        ]:
            failure = run([binary(directory, name), "--help"], success=False,
                          env={**ENVIRONMENT, variable: value})
            assert failure.returncode == 1, failure.stderr
            assert variable in failure.stderr, failure.stderr
            assert "panicked" not in failure.stderr, failure.stderr
            assert failure.stderr.startswith(f"{name}: error["), failure.stderr
        for flags, colored in [
            (["--color-diagnostics=always"], True),
            (["--color-diagnostics=auto"], False),
            (["--color-diagnostics=never"], False),
            (["--color-diagnostics=always", "--no-color-diagnostics"], False),
            (["--no-color-diagnostics", "--color-diagnostics=always"], True),
        ]:
            failure = run([binary(directory, name), *flags, "--obviously-invalid"], success=False)
            assert ("\x1b[" in failure.stderr) == colored, failure.stderr
            assert failure.stderr.count("error[") == 1, failure.stderr
        for flags, colored in [
            (["-o", "--color-diagnostics=always"], False),
            (["--color-diagnostics=always", "-o", "--color-diagnostics=never"], True),
            (["-o", "--", "--color-diagnostics=always"], True),
        ]:
            failure = run([binary(directory, name), *flags, "--obviously-invalid"], success=False)
            assert ("\x1b[" in failure.stderr) == colored, failure.stderr
        allowed = {
            "bald-elf": {"gnu", "ld.bfd", "ld.lld"},
            "bald-macho": {"darwin", "ld64.lld"},
            "bald-pe": {"link", "lld-link", "gnu", "ld.bfd", "ld.lld"},
            "bald-wasm": {"wasm", "wasm-ld"},
        }
        if name in allowed:
            for flag in ["--flavor", "-flavor"]:
                for flavor in ["ld.bfd", "ld.lld", "ld64.lld", "lld-link", "wasm-ld", "gnu", "darwin", "link", "wasm"]:
                    if flavor in allowed[name]:
                        run([binary(directory, name), flag, flavor, "--help"])
                    else:
                        failure = run([binary(directory, name), flag, flavor, "--help"], success=False)
                        assert f"cannot use {flag}" in failure.stderr, failure.stderr
    for flavor in ["ld.bfd", "ld.lld", "ld64.lld", "lld-link", "wasm-ld"]:
        for first, second in [("--flavor", "-flavor"), ("-flavor", "--flavor")]:
            failure = run([binary(directory, "bald"), first, flavor, second, "ld.bfd"], success=False)
            assert second in failure.stderr, failure.stderr
        failure = run([binary(directory, "bald"), "-flavor", flavor, "--personality=gnu"], success=False)
        assert "--personality=gnu" in failure.stderr or "--personality was removed" in failure.stderr, failure.stderr
    for flavor in ["darwin", "link", "wasm"]:
        version = run([binary(directory, "bald"), "--flavor", flavor, "--version"]).stdout
        assert "LLD" in version, f"{flavor}: missing compatibility version: {version}"
        assert "compatible with GNU linkers" not in version, version
        failure = run([binary(directory, "bald"), "-flavor", flavor,
                       "--color-diagnostics=always", "--obviously-invalid"], success=False)
        assert "\x1b[1;31merror[" in failure.stderr, failure.stderr
        assert failure.stderr.count("error[") == 1, failure.stderr
        assert "\x1b[1;31merror:" not in failure.stderr, failure.stderr
        for flag in ["--help", "--help-all"]:
            help_text = run([binary(directory, "bald"), "--flavor", flavor, flag]).stdout
            option = {"darwin": "-platform_version", "link": "/machine:", "wasm": "--no-entry"}[flavor]
            assert option in help_text, f"{flavor} {flag}: missing {option}"
            assert "elf64-x86-64" not in help_text, f"{flavor} {flag}: ELF help leaked"
    check_dependencies()
    for name in ["bald", "bald-pe"]:
        for flags in [["-m", "i386pep"], ["-flavor", "gnu", "-m", "i386pep"]]:
            for option in ["--help", "--help-all"]:
                help_text = run([binary(directory, name), *flags, option]).stdout
                assert "GNU-style PE/COFF" in help_text, help_text
                assert "--out-implib=" in help_text, help_text
                assert "elf64-x86-64" not in help_text, help_text
                assert "/machine:" not in help_text, help_text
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
            check_cache_options(directory, package, obj, flags, output)
            for name in ["bald", package]:
                check_time_trace(directory, name, [obj], flags, root / f"{package}.linked")
            if package in ["bald-macho", "bald-pe", "bald-wasm"]:
                expected = output.read_bytes()
                for override in [["--lto-library=unused-runtime"], ["--lto-library", "unused-runtime"]]:
                    # A runtime override neither chooses a format nor depends on
                    # where architecture options appear. No bitcode loads it.
                    for arguments in [[*override, *flags], [*flags, *override]]:
                        run([binary(directory, "bald"), *arguments, obj, "-o", output])
                        assert output.read_bytes() == expected, f"{package}: override changed the format"
                for name in ["bald", package]:
                    command = [binary(directory, name), *flags, obj, "-o", output, "--lto-adapter=helper"]
                    run([*command, "--lto-adapter", "helper"], env={**ENVIRONMENT, "BALD_LTO_ADAPTER": ""})
                    rejected = run([*command, "--lto-adapter=other-helper"], success=False)
                    assert "conflicting --lto-adapter values" in rejected.stderr, rejected.stderr
                    assert output.read_bytes() == expected, (name, package)
            if package != "bald-wasm":
                dependency_file = root / f"{package}.d"
                run([binary(directory, package), *flags, obj, "--dependency-file", dependency_file, "-o", output])
                assert str(obj) in dependency_file.read_text(), f"{package}: missing dependency"
                for name in ["bald", package]:
                    for literal in ["--personality=invalid", "--chroot=missing-root", "-mwasm32", "-mi386pep", "-arch"]:
                        run([binary(directory, name), *flags, obj, "-o", literal], cwd=root)
                        assert (root / literal).read_bytes()[:4] == output.read_bytes()[:4], (
                            f"{name}: output operand {literal} changed the format"
                        )
                        (root / literal).unlink()
            if package in ["bald-macho", "bald-pe"]:
                for name in ["bald", package]:
                    cache = root / f"{name}-{package}.cache"
                    command = [binary(directory, name), *flags, obj, "-o", output,
                               "--incremental", f"--cache={cache}"]
                    run(command)
                    run(command)
                    previous, cached = output.read_bytes(), cache.read_bytes()
                    counts = root / "symbol-counts.txt"
                    for selector in [
                        ["--oformat=binary"], ["--oformat=elf64-x86-64"], ["-m", "elf_x86_64"],
                        ["--filler=A5"], ["--physical-image-base=0x40000000"],
                        ["--section-order=.text"], ["--section-order="],
                        ["--section-align=.text=0x1000"], ["--spare-program-headers=2"],
                        ["--discard-section=.text"], ["--no-discard-section=.text"],
                        [f"--print-symbol-counts={counts}"], ["--print-symbol-counts", counts],
                    ]:
                        failure = run([command[0], *selector, *command[1:]], success=False)
                        option = "ELF -m" if selector[0] == "-m" else selector[0].split("=")[0]
                        assert option in failure.stderr and "requires ELF inputs" in failure.stderr, failure.stderr
                        assert output.read_bytes() == previous, f"{name}: invalid target changed the output"
                        assert cache.read_bytes() == cached, f"{name}: invalid target changed the cache"
                        assert not counts.exists(), f"{name}: refused options wrote a report"
                    run(command)
                    assert output.read_bytes() == previous, f"{name}: valid relink changed the output"
                print(f"PASS: {package} rejects ELF selectors and preserves cached outputs", flush=True)
        check_standalone_replay(
            directory, "bald-pe", objects["bald-pe"],
            ["--flavor", "ld.bfd", "--no-insert-timestamp", "-e", "entry"], root / "replay-pe",
        )
        check_standalone_replay(
            directory, "bald-wasm", objects["bald-wasm"], ["--no-entry", "--export=entry"], root / "replay-wasm",
        )
        check_diagnostic_contracts(directory, objects, root)
        check_msvc_environment(directory, objects["bald-pe"], root)
        check_output_format_probes(directory, clang, source, objects, root)
        check_wasm_information(directory, objects["bald-wasm"], root)
        check_gnu_driver_format(directory, objects["bald-pe"], root)
        check_quoting_operand(directory, objects["bald-elf"], root)
        check_native_compatibility_operands(directory, objects["bald-elf"], root)
        check_gnu_pe_operands(directory, objects["bald-pe"], root)
        for flavor in ["ld.bfd", "gnu", "link", "darwin"]:
            for selector in [["-mwasm32"], ["-m", "wasm32"]]:
                output = root / "preserved-explicit-driver"
                output.write_bytes(b"previous output")
                destination = [f"/out:{output}"] if flavor == "link" else ["-o", output]
                run([binary(directory, "bald"), "-flavor", flavor, *selector, "--no-entry",
                     objects["bald-wasm"], *destination], success=False)
                assert output.read_bytes() == b"previous output", (flavor, selector)
        for name in ["bald", "bald-pe"]:
            check_time_trace(directory, name, [objects["bald-pe"]],
                             ["-flavor", "gnu", "-m", "i386pep", "-e", "entry"], root / "mingw.exe")
        for name in ["bald", "bald-elf"]:
            check_bfd_response(directory, name, objects["bald-elf"], root)
            check_map_precedence(directory, name, objects["bald-elf"], root)
            for flavor, formats in [("ld.lld", ["binary"]), ("ld.bfd", ["binary", "ihex", "srec"])]:
                for output_format in formats:
                    output = root / f"{name}-{flavor}-{output_format}"
                    run([binary(directory, name), "-flavor", flavor, "--no-fork",
                         "-e", "entry", objects["bald-elf"], f"--oformat={output_format}", "-o", output])
                    data = output.read_bytes()
                    assert data and not data.startswith(b"\x7fELF"), f"{name}: ignored --oformat={output_format}"
                    if output_format in ["ihex", "srec"]:
                        assert data.startswith(b":" if output_format == "ihex" else b"S"), data[:32]
            for extra, output_name, success, label in [
                ([], "--fatal-warnings", True, "warning:"),
                (["--fatal-warnings"], "--no-fatal-warnings", False, "error:"),
                ([], "--no-warnings", True, "warning:"),
                (["--no-warnings"], "quiet-output", True, None),
            ]:
                result = run([binary(directory, name), "--no-fork",
                              "--warn-section-align", *extra, objects["bald-elf"], "-e", "entry",
                              "-o", output_name], cwd=root, success=success)
                if label is None:
                    assert result.stderr == "", result.stderr
                else:
                    assert label in result.stderr, result.stderr
                if label == "warning:":
                    assert "error:" not in result.stderr, result.stderr
            print(f"PASS: {name} warning switches respect operands and final LLVM policy", flush=True)
        for operand_flag in ["--cache", "--lto-library", "--threads"]:
            failure = run([binary(directory, "bald"), "-flavor", "link", "/invalid", operand_flag, "--version"], success=False)
            assert "unknown option /invalid" in failure.stderr, failure.stderr
            assert failure.stdout == "", failure.stdout
        run([binary(directory, "bald"), "-flavor", "link", "/invalid", "--version"])
        for wx in ["/WX", "/?wX", "-?WX"]:
            result = run([binary(directory, "bald"), "-flavor", "link", "/WX:no", "--unknown",
                          "--lto-library", wx, objects["bald-pe"], "/entry:entry", "/subsystem:console",
                          f"/out:{root / 'warning-output.exe'}", "--no-fork"])
            assert "warning:" in result.stderr and "error:" not in result.stderr, result.stderr
            failure = run([binary(directory, "bald"), "-flavor", "link", "--unknown", wx,
                           objects["bald-pe"], "/entry:entry", "/subsystem:console",
                           f"/out:{root / 'fatal-output.exe'}", "--no-fork"], success=False)
            assert "error:" in failure.stderr and "warning:" not in failure.stderr, failure.stderr
        for flavor, package, flags in [
            ("darwin", "bald-macho", ["-static", "-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0"]),
            ("link", "bald-pe", ["/entry:entry", "/subsystem:console"]),
        ]:
            for other, obj in objects.items():
                if other == package or other == "bald-wasm":
                    continue
                output = root / "preserve-explicit-format-output"
                output.write_bytes(b"previous output")
                destination = [f"/out:{output}"] if flavor == "link" else ["-o", output]
                failure = run([
                    binary(directory, "bald"), "-flavor", flavor, *flags, obj, *destination,
                ], success=False)
                assert "this executable links" in failure.stderr, failure.stderr
                assert output.read_bytes() == b"previous output", f"{flavor}: damaged previous output"
        # GNU-style LLD also serves MinGW; pinning it to ELF would break Clang.
        run([binary(directory, "bald"), "-flavor", "gnu", "-m", "i386pep",
             "-e", "entry", objects["bald-pe"], "-o", root / "mingw-output"])
        run([binary(directory, "bald-pe"), "-flavor", "gnu", "-m", "i386pep",
             "-e", "entry", objects["bald-pe"], "-o", root / "standalone-mingw-output"])
        ambiguous = root / "ambiguous.bc"
        run([clang, "--target=x86_64-pc-windows-msvc", "-emit-llvm", "-c", source, "-o", ambiguous])
        failure = run([binary(directory, "bald"), "--lto-library=unused-runtime", ambiguous,
                       "-o", root / "ambiguous-output"], success=False)
        assert "cannot infer the target object format" in failure.stderr, failure.stderr
        assert "-flavor" in failure.stderr, failure.stderr
        failure = run([binary(directory, "bald"), "--lto-library=unused-runtime", objects["bald-elf"],
                       "-o", root / "elf-lto-override"], success=False)
        assert "--lto-library is not supported for ELF" in failure.stderr, failure.stderr
        for flags, enabled in [
            (["--cref"], True),
            (["--cref", "--no-cref"], False),
            (["--no-cref", "--cref"], True),
        ]:
            result = run([binary(directory, "bald"), "--no-fork", "--cache=0", *flags,
                          "-e", "entry", objects["bald-elf"], "-o", root / "cref-output"])
            assert ("Cross Reference Table" in result.stdout) == enabled, result.stdout
        if platform.system() == "Linux" and shutil.which("strace"):
            for arguments, environment_threads, maximum in [
                (["--threads=1", "--cache=0"], "8", 0),
                (["--no-threads", "--cache=0"], "8", 0),
                (["--threads=2", "--no-threads", "--cache=0"], "8", 0),
                (["--threads=1", f"--cache={root / 'thread-cache'}"], "8", 1),
                (["--threads=1", f"--cache={root / 'thread-cache'}"], "8", 1),  # Warm proof path.
                ([f"--cache={root / 'thread-cache'}"], "1", 1),
                (["--threads=2", f"--cache={root / 'thread-cache'}"], "1", 2),
            ]:
                trace = root / "thread-starts.trace"
                run(["strace", "-f", "-qq", "-e", "trace=clone,clone3", "-o", trace,
                     binary(directory, "bald-wasm"), "--no-entry", "--no-fork", *arguments,
                     objects["bald-wasm"], "-o", root / "thread-output"],
                    env={**ENVIRONMENT, "BALD_THREADS": environment_threads})
                started = sum(bool(re.search(
                    r"(?:clone3?\(.*|<\.\.\. clone3? resumed>.*)\)\s+=\s+[1-9]\d*(?:\s|$)", line
                )) for line in trace.read_text().splitlines())
                assert started <= maximum, f"{arguments}: started {started} threads (limit {maximum})"
            print("PASS: Wasm cache checks respect CLI and environment thread limits", flush=True)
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
