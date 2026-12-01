#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Survey CLI contracts across drivers, frontends and response files.

Build all five binaries first. This discovery runner collects every finding;
it deliberately has no blanket expected-failure list. Reports and fixtures
belong outside the checkout. See scripts/README.md for scope and triage.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import itertools
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import tarfile
import time

from reference_lld import reference_lld
from script_support import save_json, sha256_file


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "crates/bald-driver-options/src"
SENTINEL = b"previous output must survive a rejected command\n"
ANSI = re.compile(rb"\x1b\[[0-9;]*m")


def read_bytes(path):
    return path.read_bytes() if path.is_file() else None


def pe_image_mode(path):
    data = read_bytes(path)
    if data is None or len(data) < 64 or data[:2] != b"MZ":
        return None
    pe = int.from_bytes(data[60:64], "little")
    # The MinGW fixture is PE32+. GNU can emit an empty export directory.
    if len(data) < pe + 140 or data[pe:pe + 4] != b"PE\0\0" or data[pe + 24:pe + 26] != b"\x0b\x02":
        return None
    dll = bool(data[pe + 23] & 0x20)
    export_rva = int.from_bytes(data[pe + 136:pe + 140], "little")
    if not export_rva:
        return dll, 0
    sections = int.from_bytes(data[pe + 6:pe + 8], "little")
    optional_size = int.from_bytes(data[pe + 20:pe + 22], "little")
    for index in range(sections):
        at = pe + 24 + optional_size + index * 40
        if at + 40 > len(data):
            return None
        start, size, offset = struct.unpack_from("<III", data, at + 12)
        if start <= export_rva and export_rva - start + 28 <= size:
            at = offset + export_rva - start
            if at + 28 <= len(data):
                return dll, int.from_bytes(data[at + 24:at + 28], "little")
    return None


def wasm_memory_type(path, imported):
    data = read_bytes(path)
    if data is None or data[:8] != b"\0asm\x01\0\0\0":
        return None

    def uleb(data, at):
        value = 0
        for shift in range(0, 70, 7):
            byte = data[at]
            at += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, at
        raise ValueError("invalid ULEB128")

    at = 8
    try:
        while at < len(data):
            kind = data[at]
            size, start = uleb(data, at + 1)
            at = start + size
            if kind != (2 if imported else 5):
                continue
            payload = data[start:at]
            count, pos = uleb(payload, 0)
            if count == 0:
                return None
            if imported:
                # The fixture has no external symbols. The memory is its
                # first import when --import-memory is active.
                for _ in range(2):
                    size, pos = uleb(payload, pos)
                    pos += size
                if payload[pos] != 2:
                    return None
                pos += 1
            flags, pos = uleb(payload, pos)
            minimum, pos = uleb(payload, pos)
            maximum, pos = uleb(payload, pos) if flags & 1 else (None, pos)
            exponent = uleb(payload, pos)[0] if flags & 8 else 16
            return flags, minimum, maximum, exponent
    except (IndexError, ValueError):
        return None
    return None


def binary(directory, package):
    return directory / (package + (".exe" if os.name == "nt" else ""))


@dataclass(frozen=True)
class Driver:
    name: str
    package: str
    flavor: str
    personality: str
    target: str
    flags: tuple
    schema: str
    reference: str
    warning: tuple
    fatal: tuple
    nonfatal: tuple
    quiet: tuple


def drivers(gnu_ld, mingw_ld=None):
    elf = ("x86_64-unknown-linux-gnu", ("-e", "entry"))
    pe = ("x86_64-pc-windows-msvc", ("/entry:entry", "/subsystem:console"))
    unknown_z = ("-z", "cli-audit-unknown")
    mingw_ld = mingw_ld or Path(os.environ.get("BALD_REFERENCE_MINGW_LD", "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"))
    gnu = Driver("elf-gnu", "bald-elf", "gnu", "gnu", *elf, "elf", str(gnu_ld),
                 unknown_z, ("--fatal-warnings",), ("--no-fatal-warnings",), ("--no-warnings",))
    return [
        gnu,
        replace(gnu, name="native-gnu"),
        Driver("elf-lld", "bald-elf", "gnu", "lld", *elf, "elf", reference_lld("ld.lld"),
               unknown_z, ("--fatal-warnings",), ("--no-fatal-warnings",), ("--no-warnings",)),
        Driver("macho", "bald-macho", "darwin", "lld", "x86_64-apple-macos11.0",
               ("-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0", "-dylib"),
               "macho", reference_lld("ld64.lld"), ("-s",), ("-fatal_warnings",), (), ("-w",)),
        Driver("coff", "bald-pe", "link", "lld", *pe, "coff", reference_lld("lld-link"),
               ("/align:4096",), ("/WX",), ("/WX:NO",), ()),
        Driver("mingw", "bald-pe", "gnu", "lld", "x86_64-pc-windows-msvc",
               ("-m", "i386pep", "-e", "entry", "--subsystem", "console"), "mingw",
               reference_lld("ld.lld"), (), ("--fatal-warnings",), ("--no-fatal-warnings",), ("--no-warnings",)),
        Driver("mingw-gnu", "bald-pe", "gnu", "gnu", "x86_64-pc-windows-msvc",
               ("-e", "entry", "--subsystem", "console"), "mingw", str(mingw_ld),
               (), ("--fatal-warnings",), ("--no-fatal-warnings",), ("--no-warnings",)),
        Driver("wasm", "bald-wasm", "wasm", "lld", "wasm32-unknown-unknown",
               ("--no-entry", "--export=entry"), "", reference_lld("wasm-ld"),
               unknown_z, ("--fatal-warnings",), ("--no-fatal-warnings",), ("--no-warnings",)),
    ]


def gnu_operand_options(help_text):
    options = {}
    for line in help_text.splitlines():
        if line.startswith("  -"):
            column = line.strip().split("  ", 1)[0]
            for option in re.findall(
                r"(?<!\S)(-{1,2}[\w-]+)[ =](?:[A-Z][A-Z0-9_]*(?=$|[\s,=])|<[^>]+>)", column
            ):
                options[option] = 1
    # GNU PE's help has a long-standing typo: the parser accepts --base-file,
    # and explicitly rejects the documented --base_file spelling.
    if "--base_file" in options:
        options["--base-file"] = options.pop("--base_file")
    # GNU's -G consumes a separate operand only when it is numeric. Its
    # --gpsize alias requires a value; the help presents both as SIZE.
    options.pop("-G", None)
    return options


def operand_options(driver):
    # Arity facts are shared, but the oracles below do not use Bald's scanner.
    result = {"--cache": 1, "--lto-library": 1, "--dependency-file": 1, "--reproduce": 1}
    if driver.name in ("elf-gnu", "native-gnu", "mingw-gnu"):
        # GNU and LLVM disagree about several arities. Obtain GNU's required
        # operands independently from its help rather than applying ELF.td.
        help_text = subprocess.run([driver.reference, "--help"], capture_output=True,
                                   text=True, check=True, timeout=15,
                                   env={**os.environ, "LC_ALL": "C"}).stdout
        result.update(gnu_operand_options(help_text))
        if driver.name == "mingw-gnu":
            # GNU PE's long-only spellings include -heap and -output-def.
            # Add only aliases for required options present in GNU's help.
            for line in (SCHEMAS / "mingw.txt").read_text().splitlines():
                if not line.startswith("#"):
                    kind, option = line.split()
                    if kind in ("1", "3") and option.startswith("-") and not option.startswith("--") and "-" + option in result:
                        result[option] = 1
        for line in (SCHEMAS / "native.txt").read_text().splitlines():
            if not line.startswith("#"):
                kind, option = line.split()
                assert kind == "1", line
                result[option] = 1
                if option.startswith("--") and not option[2:].startswith("l") and option != "--debug":
                    result[option[1:]] = 1
        result["-mllvm"] = 1
    elif driver.schema:
        for line in (SCHEMAS / f"{driver.schema}.txt").read_text().splitlines():
            if line.startswith("#"):
                continue
            kind, option = line.split()
            kind = int(kind)
            if kind in (1, 3) or kind >= 5:
                result[option] = 1 if kind < 5 else kind - 4
    else:
        # Wasm has a separate parser and no native option schema. Explicitly
        # enumerate its separate operands rather than importing another driver.
        result.update(dict.fromkeys([
            "-o", "-m", "-e", "--entry", "-u", "--undefined", "-L", "-l",
            "--library", "--library-path", "-z", "--export", "--export-if-defined",
            "--allow-undefined-file", "--wrap", "--Map", "--mllvm", "-mllvm",
            "--trace-symbol", "--soname", "--rsp-quoting", "--threads",
            "--thinlto-cache-dir", "--lto-obj-path", "--error-limit",
        ], 1))
    return sorted(result.items())


class Audit:
    def __init__(self, directory, work, timeout):
        self.directory, self.work, self.timeout = directory, work, timeout
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("BALD_")}
        self.environment.update(BALD_CACHE="0", BALD_THREADS="2", DEBUGINFOD_URLS="",
                                NO_COLOR="1", LC_ALL="C")
        self.findings = []
        self.checks = Counter()
        self.invocations = 0
        self.current = None

    def invoke(self, command, cwd, response=False):
        command = list(map(str, command))
        direct = command
        if response:
            rsp = cwd / "arguments.rsp"
            launcher = command[:3] if command[1:2] == ["-flavor"] else command[:1]
            windows = os.name == "nt" or launcher[1:] == ["-flavor", "link"]
            values = command[len(launcher):]
            text = subprocess.list2cmdline(values) if windows else " ".join(
                '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"' for value in values
            )
            rsp.write_bytes(os.fsencode(text) + b"\n")
            command = [*launcher, "@" + str(rsp)]
        self.invocations += 1
        try:
            p = subprocess.run(command, cwd=cwd, env=self.environment,
                               capture_output=True, timeout=self.timeout)
            return {"command": direct, "response": response, "cwd": str(cwd),
                    "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
        except subprocess.TimeoutExpired as e:
            return {"command": direct, "response": response, "cwd": str(cwd),
                    "exit": "timeout", "stdout": e.stdout or b"", "stderr": e.stderr or b""}

    def check(self, condition, contract, case, result, detail=""):
        self.checks[contract] += 1
        if not condition:
            self.findings.append({"driver": self.current.name, "contract": contract,
                                  "case": case, "detail": detail,
                                  "kind": "design-review" if contract == "shared-control-symmetry" else "behavior",
                                  **result})

    def health(self, case, result):
        self.check(isinstance(result["exit"], int) and result["exit"] >= 0,
                   "no-crash-or-timeout", case, result)
        self.check(not re.search(rb"panicked at|internal compiler error", result["stderr"]),
                   "no-panic", case, result)

    def bald_command(self, driver, frontend, incremental=False):
        package = "bald" if frontend == "universal" else driver.package
        personality = [] if driver.name == "wasm" else [f"--personality={driver.personality}"]
        flavor = [] if driver.name in ("elf-gnu", "native-gnu", "mingw-gnu") else ["-flavor", driver.flavor]
        alias = {"elf-gnu": "ld", "mingw-gnu": "x86_64-w64-mingw32-ld"}.get(driver.name)
        executable = binary(self.work / "drivers" / frontend, alias) if alias else binary(self.directory, package)
        return [executable, *flavor, *personality, "--no-fork",
                "--incremental" if incremental else "--no-incremental"]

    def operands(self, driver, root):
        # Every operand position is tested, including Mach-O's multiarg flags.
        # Run both color directions: a literal must neither enable nor disable
        # a real setting. Info literals must never short-circuit an error.
        for option, count in operand_options(driver):
            if option in ("-Xlink", "--Xlink"):
                continue  # These operands deliberately forward linker switches.
            for position in range(count):
                for payload, color, prefix in [
                    ("--color-diagnostics=always", False, []),
                    ("--color-diagnostics=never", True, ["--color-diagnostics=always"]),
                    ("--help", False, []), ("--version", False, []),
                    ("--personality=invalid", False, []), ("-mwasm32", False, []),
                ]:
                    values = ["audit-operand"] * count
                    values[position] = payload
                    flags = [*prefix, option, *values, "--cli-audit-unknown"]
                    case = f"{option}[{position}]={payload}"
                    for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                        p = self.invoke([*self.bald_command(driver, frontend), *driver.flags,
                                         *flags], root, response)
                        case_mode = f"{case}/{frontend}/{'rsp' if response else 'argv'}"
                        self.health(case_mode, p)
                        self.check(p["exit"] != 0, "operand-does-not-exit-successfully", case_mode, p)
                        self.check(bool(ANSI.search(p["stderr"])) == color,
                                   "operand-does-not-change-color", case_mode, p)
                        self.check(not p["stdout"], "operand-does-not-print-info", case_mode, p)
                        if payload == "--personality=invalid":
                            self.check(b"unknown --personality 'invalid'" not in p["stderr"],
                                       "operand-does-not-select-personality", case_mode, p)
                        if payload == "-mwasm32" and driver.name != "wasm":
                            self.check(not re.search(rb"WebAssembly|use bald-wasm", p["stderr"]),
                                       "operand-does-not-select-wasm", case_mode, p)

    def compatibility_operands(self, driver, root, obj):
        if driver.name not in ("elf-gnu", "native-gnu", "mingw-gnu"):
            return
        output = root / "literal-controls-output"
        base = [*driver.flags, str(obj), "-o", str(output)]
        baseline = self.invoke([*self.bald_command(driver, "standalone"), *base], root)
        if baseline["exit"] != 0:
            raise RuntimeError(f"{driver.name} compatibility fixture failed: {baseline['stderr']!r}")
        expected = output.read_bytes()
        # These accepted advisory controls intentionally ignore their operands.
        # A flag-looking value must neither change the driver nor hide the link
        # behind a successful help/version response.
        for option in ["--thread-count-initial", "--thread-count-middle", "--thread-count-final",
                       "--icf-iterations", "--hash-bucket-empty-fraction", "--rosegment-gap",
                       "--build-id-chunk-size-for-treehash", "--build-id-min-file-size-for-treehash"]:
            for value in ["--personality=invalid", "--chroot=missing-root", "-mwasm32", "-mi386pep",
                          "-arch", "--help", "--version", "--"]:
                for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                    output.write_bytes(SENTINEL)
                    p = self.invoke([*self.bald_command(driver, frontend), option, value, *base], root, response)
                    case = f"{option}={value}/{frontend}/{'rsp' if response else 'argv'}"
                    self.health(case, p)
                    self.check(p["exit"] == 0 and read_bytes(output) == expected,
                               "literal-compatibility-operands-preserve-link", case, p)

    def mingw_output_modes(self, driver, root, obj):
        if driver.name != "mingw-gnu":
            return
        out = root / "output-mode.exe"
        switches = ("--dll", "-shared", "-pie", "-no-pie")
        # A DLL header and default exports are separate decisions in GNU PE.
        sequences = [(), *((flag,) for flag in switches)]
        sequences.extend(itertools.permutations(switches, 2))
        sequences.extend(itertools.permutations(switches, 3))
        for flags, exports in itertools.product(sequences, [(), ("--exclude-all-symbols",)]):
            args = [*driver.flags, *flags, *exports, str(obj), "-o", out]
            out.unlink(missing_ok=True)
            reference = self.invoke([driver.reference, *args], root)
            expected = pe_image_mode(out)
            if reference["exit"] != 0 or expected is None:
                raise RuntimeError(f"GNU MinGW output mode fixture failed for {flags}: {reference['stderr']!r}")
            for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                out.unlink(missing_ok=True)
                p = self.invoke([*self.bald_command(driver, frontend), *args], root, response)
                case = f"{flags + exports}/{frontend}/{'rsp' if response else 'argv'}"
                actual = pe_image_mode(out)
                self.health(case, p)
                self.check(p["exit"] == 0 and actual == expected,
                           "reference-pe-output-mode", case, p,
                           f"(DLL bit, named export count): GNU {expected}, Bald {actual}")

    def macho_output_modes(self, driver, root, obj):
        if driver.name != "macho":
            return
        out = root / "macho-output"
        stub = root / "libSystem.tbd"
        stub.write_text(
            "--- !tapi-tbd-v3\narchs: [ x86_64 ]\nplatform: macosx\n"
            "install-name: /usr/lib/libSystem.B.dylib\nexports:\n"
            "  - archs: [ x86_64 ]\n    symbols: [ dyld_stub_binder ]\n...\n"
        )
        # Apple's ld64 implements all these output kinds. The pinned
        # ld64.lld ignores -r and -static, so use the ld64 mode rules here.
        kinds = {"-r": 1, "-execute": 2, "-dylib": 6, "-bundle": 8, "-static": 2}
        cases = []
        for flags in [*((flag,) for flag in kinds), *itertools.permutations(kinds, 2)]:
            mode = flags[-1]
            if flags in (("-r", "-static"), ("-static", "-execute")):
                mode = flags[0]
            cases.append((flags, kinds[mode], mode == "-execute", None))
        cases.extend([
            (("-r", "-no_pie"), 1, False, None),
            (("-r", "-pie", "-dylib"), 6, False, None),
            (("-pie", "-no_pie"), 0, False, "-pie and -no_pie"),
            (("-no_pie", "-pie"), 0, False, "-pie and -no_pie"),
            (("-r", "-pie"), 0, False, "-r and -pie"),
            (("-pie", "-r"), 0, False, "-r and -pie"),
        ])
        # Check both sides of each output-kind restriction.
        finals = ("-execute", "-static", "-bundle", "-dylib")
        for extra, supported in [
            (("-stack_size", "0x100000"), ("-execute", "-static")),
            (("-pagezero_size", "0x4000"), ("-execute", "-static")),
            (("-pagezero_size", "0"), tuple(kinds)),
            (("-rpath", "@loader_path"), ("-execute", "-bundle", "-dylib")),
            (("-dyld_env", "A=B"), ("-execute",)),
            (("-dead_strip",), finals),
            (("-client_name", "client"), finals),
            (("-init", "_entry"), ("-dylib",)),
        ]:
            for mode in kinds:
                conflict = None if mode in supported else extra[0]
                cases.append(((mode, *extra), kinds[mode], mode == "-execute", conflict))
        cases.extend([
            (("-r", "-fixup_chains"), 0, False, "-fixup_chains"),
            (("-r", "-map", "partial.map"), 0, False, "-map is not supported"),
        ])
        # Place output switches before -arch on the autodetected CLI.
        architecture = [flag for flag in driver.flags if flag != "-dylib"]
        for flags, kind, dynamic, conflict in cases:
            for frontend, response in itertools.product(["universal", "standalone", "autodetect"], [False, True]):
                launcher = ([binary(self.directory, "bald"), "--no-fork", "--no-incremental"]
                            if frontend == "autodetect" else self.bald_command(driver, frontend))
                inputs = [obj, stub] if dynamic or conflict == "-pie and -no_pie" else [obj]
                args = [*flags, *architecture, "-e", "_entry", *inputs, "-o", out]
                out.write_bytes(SENTINEL)
                result = self.invoke([*launcher, *args], root, response)
                case = f"{flags}/{frontend}/{'rsp' if response else 'argv'}"
                self.health(case, result)
                image = read_bytes(out)
                if conflict is not None:
                    self.check(result["exit"] != 0 and conflict.encode() in result["stderr"] and image == SENTINEL,
                               "macho-output-conflict", case, result,
                               f"expected {conflict} diagnostic and preserved output")
                else:
                    actual = None
                    if image is not None and len(image) >= 32 and image[:4] == b"\xcf\xfa\xed\xfe":
                        actual = (int.from_bytes(image[12:16], "little"), bool(image[24] & 4))
                    expected = (kind, dynamic or kind in (6, 8))
                    self.check(result["exit"] == 0 and actual == expected,
                               "macho-output-kind", case, result, f"expected {expected}, received {actual}")

    def wasm_partial_memory(self, driver, root, obj):
        if driver.name != "wasm":
            return
        out = root / "memory.o"
        variants = [
            ((), None),
            (("--initial-memory=262144",), None),
            (("--max-memory=327680",), None),
            (("--initial-heap=131072",), None),
            (("--initial-memory=262144", "--no-growable-memory"), None),
            (("--page-size=1", "--initial-memory=7", "--max-memory=9"), None),
            (("--initial-memory=123",), "initial memory must be aligned"),
            (("--max-memory=123",), "maximum memory must be aligned"),
            (("--initial-heap=123",), "initial heap must be aligned"),
            (("--initial-memory=262144", "--max-memory=196608"), "maximum memory too small"),
        ]
        for (flags, diagnostic), imported in itertools.product(variants, [False, True]):
            imports = ["--import-memory"] if imported else []
            args = ["-r", *imports, *flags, obj, "-o", out]
            out.unlink(missing_ok=True)
            reference = self.invoke([driver.reference, *args], root)
            expected = wasm_memory_type(out, imported)
            if diagnostic is None:
                if reference["exit"] != 0 or expected is None:
                    raise RuntimeError(f"wasm-ld memory fixture failed for {flags}: {reference['stderr']!r}")
            elif reference["exit"] == 0 or diagnostic.encode() not in reference["stderr"]:
                raise RuntimeError(f"wasm-ld did not reject {flags}: {reference['stderr']!r}")
            for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                out.write_bytes(SENTINEL)
                result = self.invoke([*self.bald_command(driver, frontend), *args], root, response)
                case = f"{flags}/imported={imported}/{frontend}/{'rsp' if response else 'argv'}"
                self.health(case, result)
                if diagnostic:
                    self.check(result["exit"] != 0 and diagnostic.encode() in result["stderr"]
                               and read_bytes(out) == SENTINEL, "wasm-partial-memory-rejects-invalid", case, result,
                               f"expected {diagnostic} and preserved output")
                else:
                    actual = wasm_memory_type(out, imported)
                    self.check(result["exit"] == 0 and actual == expected, "reference-wasm-memory-type", case, result,
                               f"wasm-ld {expected}, Bald {actual}")

    @staticmethod
    def profile(result):
        stderr = ANSI.sub(b"", result["stderr"])
        return [result["exit"] == 0, len(re.findall(rb"\bwarning:", stderr)),
                len(re.findall(rb"\berror(?:\[[^\]]+\])?:", stderr))]

    def warnings(self, driver, root, obj):
        if not driver.warning:
            return
        # Cover the full small warning-policy state space, including repeated
        # toggles, not just the two obvious orders of one pair.
        switches = [driver.fatal]
        if driver.nonfatal:
            switches.append(driver.nonfatal)
        if driver.quiet:
            switches.append(driver.quiet)
        sequences = [()] + [(x,) for x in switches] + list(itertools.product(switches, repeat=2))
        out = root / "linked-output"
        for sequence in sequences:
            for warning_first in [False, True]:
                policy = list(itertools.chain.from_iterable(sequence))
                flags = [*driver.warning, *policy] if warning_first else [*policy, *driver.warning]
                args = [*driver.flags, str(obj), *flags, "-o", str(out)]
                if driver.name == "coff":
                    args = [*driver.flags, str(obj), *flags, f"/out:{out}"]
                reference = self.invoke([driver.reference, *args], root)
                self.health(str(flags) + "/reference", reference)
                expected = self.profile(reference)
                quiet_extension = driver.name == "wasm" and driver.quiet in sequence
                if quiet_extension:
                    expected = [True, 0, 0]
                for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                    out.write_bytes(SENTINEL)
                    p = self.invoke([*self.bald_command(driver, frontend), *args], root, response)
                    case = f"{flags}/{frontend}/{'rsp' if response else 'argv'}"
                    self.health(case, p)
                    if not quiet_extension:
                        p["reference"] = {**reference, "stdout": reference["stdout"].decode(errors="replace"),
                                          "stderr": reference["stderr"].decode(errors="replace")}
                    self.check(self.profile(p) == expected,
                               "shared-warning-policy" if quiet_extension else "reference-warning-policy", case, p,
                               f"reference profile [success,warnings,errors]: {expected}; "
                               f"Bald: {self.profile(p)}")
                    allowed = (SENTINEL,) if driver.name == "wasm" else (None, SENTINEL)
                    self.check(p["exit"] == 0 or read_bytes(out) in allowed,
                               "failed-link-does-not-publish-image", case, p)

    def links(self, driver, root, obj):
        out = root / "linked-output"
        base = [*driver.flags, str(obj)]
        base += [f"/out:{out}"] if driver.name == "coff" else ["-o", str(out)]
        baseline = self.invoke([*self.bald_command(driver, "standalone"), *base], root)
        if baseline["exit"] != 0:
            raise RuntimeError(f"{driver.name} baseline fixture failed: {baseline['stderr']!r}")
        expected = out.read_bytes()
        # Exercise shared controls, flagging unsupported controls for design review.
        variants = [[], ["--threads=1"], ["--threads=2"], ["--no-threads"],
                    ["--stats"], ["--perf"], ["--cache=0"],
                    ["--threads=1", "--threads=2"], ["--threads=2", "--threads=1"],
                    ["--time-trace"], ["--dependency-file=dependencies.d"]]
        for flags in variants:
            results = []
            for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                out.write_bytes(SENTINEL)
                p = self.invoke([*self.bald_command(driver, frontend), *base, *flags], root, response)
                case = f"{flags}/{frontend}/{'rsp' if response else 'argv'}"
                self.health(case, p)
                self.check(p["exit"] == 0, "shared-control-symmetry", case, p)
                if p["exit"] == 0:
                    self.check(read_bytes(out) == expected, "observability-preserves-image", case, p)
                results.append(self.profile(p))
            self.check(all(x == results[0] for x in results), "frontend-response-equivalence",
                       str(flags), p, str(results))
        for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
            cache = root / f"{frontend}-{response}.cache"
            out.unlink(missing_ok=True)
            warm_expected = None
            for attempt in range(2):
                p = self.invoke([*self.bald_command(driver, frontend, incremental=True), *base,
                                 "--stats", f"--cache={cache}"], root, response)
                case = f"cache-{attempt}/{frontend}/{'rsp' if response else 'argv'}"
                self.health(case, p)
                image = read_bytes(out)
                if attempt == 0:
                    warm_expected = image
                self.check(p["exit"] == 0 and bool(image) and image == warm_expected,
                           "incremental-link-preserves-image", case, p)
                self.check((b"null-link:" in p["stderr"]) == bool(attempt),
                           "incremental-link-reuses-output", case, p)
            out.unlink(missing_ok=True)
            p = self.invoke([*self.bald_command(driver, frontend, incremental=True), *base,
                             "--stats", "--cache=0"], root, response)
            case = f"cache-disabled/{frontend}/{'rsp' if response else 'argv'}"
            self.health(case, p)
            self.check(p["exit"] == 0 and read_bytes(out) == warm_expected and b"null-link:" not in p["stderr"],
                       "explicit-cache-disable-preserves-incremental-layout", case, p)
        # Destination validation must protect inputs and reject reports that
        # would be published at the main image's destination.
        map_option = {"macho": "-map", "coff": "/lldmap:"}.get(driver.name, "--Map=")
        for destination in ["--dependency-file=", "--time-trace=", "--reproduce=", map_option]:
            for path in [obj, out, root / "missing-parent" / "report"]:
                for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
                    out.write_bytes(SENTINEL)
                    before = obj.read_bytes()
                    option = [destination, str(path)] if destination == "-map" else [destination + str(path)]
                    p = self.invoke([*self.bald_command(driver, frontend), *base, *option], root, response)
                    case = f"{destination.rstrip('=:')} -> {path.name}/{frontend}/{'rsp' if response else 'argv'}"
                    self.health(case, p)
                    self.check(p["exit"] != 0, "unsafe-report-is-rejected", case, p)
                    self.check(read_bytes(obj) == before, "report-preserves-input", case, p)
                    allowed = (SENTINEL,) if driver.name == "wasm" else (None, SENTINEL)
                    self.check(read_bytes(out) in allowed, "rejected-report-does-not-publish-image", case, p)
                    if read_bytes(obj) != before:
                        obj.write_bytes(before)

    def format_and_stream_contracts(self, driver, root, obj):
        out = root / "format-conflict"
        # Exercise the default grammar, where these switches are recognized
        # before the object determines the format.
        if driver.name == "native-gnu":
            commands = {
                "universal": binary(self.directory, "bald"),
                "standalone": binary(self.directory, "bald-elf"),
            }
            for frontend, response, (flags, diagnostic) in itertools.product(
                commands, [False, True], [
                    (["--dll"], b"--dll requires PE/COFF inputs"),
                    (["/dll"], b"/dll requires PE/COFF inputs"),
                    (["-dylib"], b"-dylib requires Mach-O inputs"),
                    (["-bundle"], b"-bundle requires Mach-O inputs"),
                    (["-execute"], b"-execute requires Mach-O inputs"),
                    (["-arch", "x86_64"], b"Mach"),
                ]
            ):
                out.write_bytes(SENTINEL)
                p = self.invoke([commands[frontend], "--no-fork", *flags, *driver.flags,
                                 obj, "-o", out], root, response)
                case = f"{flags}/{frontend}/{'rsp' if response else 'argv'}"
                self.health(case, p)
                self.check(p["exit"] != 0 and diagnostic in p["stderr"] and read_bytes(out) == SENTINEL,
                           "reject-foreign-output-option", case, p)
        destination = ["/out:-"] if driver.name == "coff" else ["-o", "-"]
        candidates = {
            "macho": (["-t"], ["-map", "-"]),
            "coff": (["/lldmap:-"],),
            "mingw": (["--Map=-"], ["--dependency-file=-"]),
        }.get(driver.name, (["--print-map"], ["--Map=-"]))
        for frontend, response in itertools.product(["universal", "standalone"], [False, True]):
            command = [*self.bald_command(driver, frontend), *driver.flags, obj, *destination]
            case = f"{frontend}/{'rsp' if response else 'argv'}"
            p = self.invoke([*command, "--stats"], root, response)
            self.health(case, p)
            magic = (b"\x7fELF" if driver.name in ("elf-gnu", "native-gnu", "elf-lld")
                     else {"macho": b"\xcf\xfa\xed\xfe", "wasm": b"\0asm"}.get(driver.name, b"MZ"))
            self.check(p["exit"] == 0 and p["stdout"].startswith(magic),
                       "stream-output-starts-with-image", case, p)
            for flags in candidates:
                p = self.invoke([*command, *flags], root, response)
                description = f"{flags}/{case}"
                self.health(description, p)
                self.check(p["exit"] != 0 and not p["stdout"] and b"text reports to standard output" in p["stderr"],
                           "stream-output-rejects-text-report", description, p)

    def paths(self, driver, root, obj):
        examples = [
            ("spaces", "input dir/input name.o", "output with spaces"),
            ("unicode", "日本語 München/δοκιμή.o", "wynik ćma"),
            ("punctuation", "O'Brian & family/input #1.o", "result #1"),
            ("leading-at", "./@input.o", "output"),
        ]
        if os.name == "posix":
            examples.extend([
                ("backslashes", r"input dir\name.o", r"output dir\name"),
                ("double-quotes", 'input "quote".o', 'output "quote"'),
                ("native-input", os.fsdecode(b"input-\xff.o"), "output"),
                ("native-output", "input.o", os.fsdecode(b"output-\xff.bin")),
                ("joined-native-output", "input.o", os.fsdecode(b"output-\xff.bin")),
            ])
        original = obj.read_bytes()
        for label, src, dest in examples:
            cwd = root / ("path-" + label)
            input_path = cwd / src
            input_path.parent.mkdir(parents=True)
            input_path.write_bytes(original)
            output_path = cwd / dest
            if driver.name == "coff":
                output_args = [("/OUT:" if label == "joined-native-output" else "/out:") + dest]
            elif label == "joined-native-output":
                output_args = ["--output=" + dest]
            else:
                output_args = ["-o", dest]
            flags = [*driver.flags, *output_args, src]
            reference = self.invoke([driver.reference, *flags], cwd)
            reference_output = read_bytes(output_path)
            if reference["exit"] != 0 or reference_output is None:
                # Some reference drivers only accept separated output spelling.
                self.health(label + "/reference", reference)
                if label != "joined-native-output":
                    self.check(False, "reference-path-links", label, reference)
                continue
            baseline = None
            for frontend, response in itertools.product(("universal", "standalone"), (False, True)):
                output_path.unlink(missing_ok=True)
                result = self.invoke([*self.bald_command(driver, frontend), *flags], cwd, response)
                case = f"{label}/{frontend}/{'response' if response else 'argv'}"
                output = read_bytes(output_path)
                self.health(case, result)
                self.check(result["exit"] == 0 and output is not None, "path-links", case, result)
                self.check(read_bytes(input_path) == original, "path-preserves-input", case, result)
                if output is not None:
                    if baseline is None:
                        baseline = output
                    self.check(output == baseline, "path-output-bytes", case, result)

    def reproduction_version(self, driver, root, obj):
        for frontend in ("universal", "standalone"):
            cwd = root / ("repro-version-" + frontend)
            cwd.mkdir()
            command = self.bald_command(driver, frontend)
            banner = self.invoke([*command, "--version"], cwd)
            self.health(frontend, banner)
            match = re.search(rb"\bbald-([0-9]+\.[0-9]+\.[0-9][0-9A-Za-z.+-]*)", banner["stdout"])
            self.check(banner["exit"] == 0 and match is not None, "frontend-version-banner", frontend, banner)
            if match is None:
                continue
            flags = ["/out:out", "/reproduce:link.tar"] if driver.name == "coff" else [
                "-o", "out", "--reproduce=link.tar",
            ]
            result = self.invoke([*command, *driver.flags, *flags, obj], cwd)
            self.health(frontend, result)
            try:
                with tarfile.open(cwd / "link.tar") as archive:
                    version = archive.extractfile("link/version.txt").read().strip()
            except (OSError, tarfile.TarError, KeyError) as error:
                self.check(False, "reproduction-version", frontend, result, str(error))
                continue
            self.check(result["exit"] == 0 and version == b"bald " + match[1], "reproduction-version",
                       frontend, result, f"banner version {match[1]!r}, archived {version!r}")

    def run(self, selected, clang):
        for driver in selected:
            self.current = driver
            root = self.work / driver.name
            root.mkdir()
            alias_name = {"elf-gnu": "ld", "mingw-gnu": "x86_64-w64-mingw32-ld"}.get(driver.name)
            if alias_name:
                for frontend, package in [("universal", "bald"), ("standalone", driver.package)]:
                    alias = binary(self.work / "drivers" / frontend, alias_name)
                    alias.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        os.link(binary(self.directory, package), alias)
                    except OSError:
                        shutil.copy2(binary(self.directory, package), alias)
            source, obj = root / "entry.c", root / "entry.o"
            source.write_text("int entry(void) { return 42; }\n")
            subprocess.run([clang, "--target=" + driver.target, "-c", "-O1",
                            "-fno-stack-protector", str(source), "-o", str(obj)], check=True)
            original = sha256_file(obj)
            start, failures = self.invocations, len(self.findings)
            self.links(driver, root, obj)
            self.warnings(driver, root, obj)
            self.operands(driver, root)
            self.compatibility_operands(driver, root, obj)
            self.mingw_output_modes(driver, root, obj)
            self.macho_output_modes(driver, root, obj)
            self.wasm_partial_memory(driver, root, obj)
            self.format_and_stream_contracts(driver, root, obj)
            self.paths(driver, root, obj)
            self.reproduction_version(driver, root, obj)
            if sha256_file(obj) != original:
                raise RuntimeError(f"{driver.name} corrupted the fixture")
            print(f"{driver.name}: {self.invocations - start} invocations, "
                  f"{len(self.findings) - failures} failed checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing all five Bald binaries")
    parser.add_argument("--work", required=True, type=Path, help="new directory outside the checkout")
    parser.add_argument("--driver", action="append", help="select drivers; repeat to select several")
    parser.add_argument("--gnu-ld", type=Path,
                        default=Path(os.environ.get("BALD_REFERENCE_GNU_LD", "/opt/bald-test/binutils-2.44/bin/ld")))
    parser.add_argument("--mingw-ld", type=Path,
                        default=Path(os.environ.get("BALD_REFERENCE_MINGW_LD", "/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld")))
    parser.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args()
    work = args.work.resolve()
    if work.is_relative_to(ROOT):
        parser.error("--work must be outside the checkout (reports and fixtures are bulk output)")
    selected = drivers(args.gnu_ld.resolve(), args.mingw_ld.resolve())
    if args.driver:
        unknown = set(args.driver) - {d.name for d in selected}
        if unknown:
            parser.error(f"unknown drivers: {sorted(unknown)}")
        selected = [d for d in selected if d.name in args.driver]
    directory = args.directory.resolve()
    for path in [binary(directory, "bald"), *(binary(directory, d.package) for d in selected),
                 *(Path(d.reference) for d in selected)]:
        if not path.is_file():
            parser.error(f"missing executable: {path}")
    clang = shutil.which("clang")
    if not clang:
        parser.error("clang is required for the four object-format fixtures")
    work.mkdir(parents=True, exist_ok=False)
    audit = Audit(directory, work, args.timeout)
    audit.provenance = {
        "binaries": {str(path): sha256_file(path) for path in
                     sorted({binary(directory, "bald"), *(binary(directory, d.package) for d in selected)})},
        "references": {d.name: {"executable": d.reference,
                       "version": subprocess.run([d.reference, "--version"], capture_output=True,
                                  text=True, timeout=args.timeout).stdout.strip()} for d in selected},
    }
    start = time.monotonic()
    try:
        audit.run(selected, clang)
    finally:
        # Preserve evidence even when a later fixture/tool fails to start.
        save_report(audit, work, start)
    return bool(audit.findings)


def save_report(audit, work, start):
    groups = Counter((f["driver"], f["contract"]) for f in audit.findings)
    findings = [{**f, "stdout": f["stdout"].decode(errors="replace"),
                 "stderr": f["stderr"].decode(errors="replace")} for f in audit.findings]
    report = {"provenance": audit.provenance, "invocations": audit.invocations, "checks": dict(audit.checks),
              "seconds": time.monotonic() - start, "findings": findings}
    save_json(work / "findings.json", report)
    lines = [f"{audit.invocations} invocations; {sum(audit.checks.values())} checks; "
             f"{len(findings)} failures in {len(groups)} driver/contract groups."]
    for (driver, contract), count in sorted(groups.items()):
        example = next(f for f in findings if (f["driver"], f["contract"]) == (driver, contract))
        lines += [f"\n{driver}: {contract} ({count})", f"  {example['case']}",
                  f"  cd {shlex.quote(example['cwd'])} && {shlex.join(example['command'])}"]
    (work / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", errors="backslashreplace")
    print(lines[0])
    print(f"Full report and reproductions: {work / 'findings.json'}")


if __name__ == "__main__":
    raise SystemExit(main())
