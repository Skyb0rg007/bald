"""SDK-free tools for adapted Apple ld64 source fixtures.

The original Makefiles remain the macOS acceptance tests. These recipes
cross-compile their source fixtures and check specific output properties.
"""

import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess

from script_support import load_script, sha256_file

audit = load_script("test-incremental-fallbacks.py", "ld64_cross_emulation")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class Image:
    def __init__(self, path):
        self.path = path
        self.data = data = path.read_bytes()
        require(len(data) >= 32 and data[:4] == b"\xcf\xfa\xed\xfe", "not a Mach-O 64 image")
        self.cpu = struct.unpack_from("<I", data, 4)[0]
        self.flags = struct.unpack_from("<I", data, 24)[0]
        self.sections, self.symbols, self.segments, self.commands = {}, {}, [], set()
        at = 32
        command_end = 32 + struct.unpack_from("<I", data, 20)[0]
        require(command_end <= len(data), "load commands exceed file")
        symbols = None
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            require(at + 8 <= command_end, "truncated load command")
            command, size = struct.unpack_from("<II", data, at)
            require(size >= 8 and at + size <= command_end, "invalid load command size")
            self.commands.add(command)
            if command == 0x19:
                require(size >= 72, "truncated segment")
                address, memsz, offset, filesz = struct.unpack_from("<QQQQ", data, at + 24)
                require(offset + filesz <= len(data) and filesz <= memsz, "segment exceeds file/memory")
                self.segments.append((address, memsz, offset, filesz))
                count = struct.unpack_from("<I", data, at + 64)[0]
                require(72 + 80 * count <= size, "section headers exceed segment command")
                for i in range(count):
                    pos = at + 72 + i * 80
                    name, segment = [data[p:p + 16].split(b"\0")[0].decode() for p in (pos, pos + 16)]
                    addr, length, fileoff, align = struct.unpack_from("<QQII", data, pos + 32)
                    flags = struct.unpack_from("<I", data, pos + 64)[0]
                    zerofill = flags & 0xff in (1, 0xc, 0x12)
                    require(address <= addr and addr + length <= address + memsz, "section outside segment")
                    require(align < 64 and addr % (1 << align) == 0, "misaligned output section")
                    require(zerofill or fileoff + length <= len(data), "section exceeds file")
                    self.sections[segment, name] = {"address": addr, "size": length,
                        "offset": fileoff, "align": align, "flags": flags}
            elif command == 2:
                require(size >= 24, "truncated symbol command")
                symbols = struct.unpack_from("<IIII", data, at + 8)
            at += size
        require(at == command_end, "load command count/size disagree")
        self.section_order = list(self.sections)
        if symbols:
            start, count, strings, stringsize = symbols
            require(start + 16 * count <= len(data) and strings + stringsize <= len(data), "symbol tables exceed file")
            for i in range(count):
                index, kind, section, desc, value = struct.unpack_from("<IBBHQ", data, start + 16 * i)
                if kind & 0xe0:
                    continue
                require(index < stringsize, "symbol name exceeds string table")
                end = data.find(b"\0", strings + index, strings + stringsize)
                require(end != -1, "unterminated symbol name")
                name = data[strings + index:end].decode()
                require(section <= len(self.sections), "invalid symbol section")
                self.symbols[name] = {"value": value, "kind": kind, "section": section, "desc": desc}

    def value(self, name):
        require(name in self.symbols, f"missing symbol {name}")
        return self.symbols[name]["value"]

    def symbol_section(self, name):
        require(name in self.symbols, f"missing symbol {name}")
        section = self.symbols[name]["section"]
        return self.section_order[section - 1] if section else None

    def runtime(self, arch, expected, entry="_main"):
        require(self.cpu == {"arm64": 0x100000c, "x86_64": 0x1000007}[arch],
                "image CPU type does not match the requested emulator")
        require(0x80000034 not in self.commands, "emulation needs classic fixups, not encoded chains")
        # LLD retains this unused loader symbol even when no user import is
        # called. It has no emulated implementation: a binder call will fault.
        undefined = [name for name, sym in self.symbols.items()
                     if sym["kind"] & 0xe == 0 and name != "dyld_stub_binder"]
        require(not undefined, f"emulation requires a self-contained image: {undefined}")
        require(sum(size for _, size, _, _ in self.segments) <= 64 * 1024 * 1024,
                "image exceeds the 64 MiB fixture emulation limit")
        target = audit.Target("ld64-cross", "macho", "", arch)
        actual = audit.native_run(self.path, target, "llvm-nm", entry_symbol=entry, reject_os=True)
        require(actual == expected, f"{entry} returned {actual}, expected {expected}")
        return {"engine": "Unicorn", "entry": entry, "result": actual,
                "load_slide": 0, "fixups": "classic", "instruction_budget": 1000000}


# These fixtures include stdio.h without using its declarations. Remove only
# that unused include in private copies; no fake libc or SDK headers are used.
UNUSED_STDIO = {"zero-fill", "weak-def-flag", "section-labels"}


class Fixture:
    def __init__(self, original, directory, arch, timeout=30):
        self.original, self.directory, self.arch = original, directory, arch
        self.inputs, self.adaptations, self.cache = {}, [], {}
        self.prepare_log = directory / "prepare.log"
        self.timeout = timeout
        self.serial = 0
        self.platform = directory / "platform"
        self.platform.mkdir(parents=True)
        (self.platform / "libSystem.tbd").write_text(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n"
            "install-name: '/usr/lib/libSystem.B.dylib'\nexports:\n"
            "  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n")
        for path in sorted(original.rglob("*")):
            if path.is_file():
                relative = path.relative_to(original)
                self.inputs[str(relative)] = sha256_file(path)
                target = directory / "source" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                data = path.read_bytes()
                if original.name in UNUSED_STDIO and path.suffix == ".c":
                    changed = re.sub(rb"(?m)^\s*#include\s*<stdio\.h>[^\n]*\n", b"\n", data)
                    if changed != data:
                        self.adaptations.append(f"{relative}: removed unused stdio.h include")
                    data = changed
                target.write_bytes(data)

    def command(self, command, log):
        command = list(map(str, command))
        with log.open("a") as output:
            output.write("$ " + shlex.join(command) + "\n")
            output.flush()
            process = subprocess.run(command, cwd=self.directory, env=dict(os.environ, BALD_CACHE="0"),
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=self.timeout)
            text = process.stdout.decode(errors="replace")
            output.write(text)
        if process.returncode:
            raise RuntimeError(f"command exited {process.returncode}: {shlex.join(command)}\n{text[-1200:]}")
        return text

    def cc(self, filename, *flags):
        key = filename, flags
        if key not in self.cache:
            output = self.directory / f"input-{len(self.cache)}.o"
            command = ["clang", "--target=" + self.arch + "-apple-macos11", "-fcommon",
                       "-ffreestanding", "-fno-stack-protector", "-O0", "-c"]
            if Path(filename).suffix.lower() == ".s":
                command += ["-x", "assembler-with-cpp"]
            self.command([*command, *flags, self.directory / "source" / filename, "-o", output], self.prepare_log)
            self.cache[key] = output
        return self.cache[key]

    def archive(self, name, files):
        output = self.directory / name
        if not output.exists():
            self.command(["llvm-ar", "rcs", output, *files], self.prepare_log)
        return output


class Recipe:
    def __init__(self, fixture, directory, linker, reference=False, variant="default"):
        self.fixture, self.directory, self.linker, self.reference = fixture, directory, linker, reference
        self.arch = fixture.arch
        self.variant = variant
        self.log = directory / "commands.log"
        self.links = self.runs = 0
        self.observations = []

    def cc(self, filename, *flags):
        return self.fixture.cc(filename, *flags)

    def archive(self, name, files):
        return self.fixture.archive(name, files)

    def link(self, files, flags=(), *, dylib=False):
        output = self.directory / f"image-{self.links}"
        command = [self.linker]
        if not self.reference:
            command += ["--no-fork", "--threads=1"]
        command += ["-arch", self.arch, "-platform_version", "macos", "11.0", "11.0",
                    "-no_fixup_chains", "-o", output]
        command += ["-dylib"] if dylib else ["-e", "_main", "-pagezero_size", "0",
                                            "-L", self.fixture.platform, "-lSystem"]
        self.links += 1
        self.fixture.command([*command, *flags, *files], self.log)
        image = Image(output)
        self.observations.append({"image": output.name, "flags": list(flags), "dylib": dylib})
        return image

    def runtime(self, image, expected=0, entry="_main"):
        observation = image.runtime(self.arch, expected, entry)
        self.runs += 1
        self.observations.append(observation)

    def present(self, image, *names):
        for name in names:
            require(name in image.symbols, f"missing symbol {name}")

    def absent(self, image, *names):
        for name in names:
            require(name not in image.symbols, f"unexpected symbol {name}")

    def record(self):
        return {"links": self.links, "executions": self.runs, "observations": self.observations}
