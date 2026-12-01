#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Inventory incremental-link coverage, without benchmarking.

Run from a checkout with a freshly built bald:
  uv run --managed-python --script scripts/test-incremental-fallbacks.py \
      target/ci-test/bald --work /tmp/bald-fallback-audit

Every isolated case starts with a cold link and an unchanged-link control.
Each edit/revert/repeat is followed by a cached link, a cache-disabled scratch
link, and another unchanged-link control. Preserve commands, sources, stderr,
images and JSON results. Classify the FINAL outcome, not intermediate failed
patch attempts. Generic diagnostics remain unclassified unless a controlled
boundary experiment establishes the policy responsible.
"""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time

import unicorn as uc
from unicorn import arm64_const as a64, riscv_const as rv, x86_const as x86

from script_support import load_script, positive_int, sha256_file


@dataclass(frozen=True)
class Target:
    name: str
    kind: str
    triple: str
    arch: str


TARGETS = [
    Target("elf-arm", "elf", "armv7-linux-gnueabihf", "arm"),
    Target("elf-armeb", "elf", "armeb-linux-gnueabi", "armeb"),
    Target("elf-riscv32", "elf", "riscv32-linux-gnu", "riscv32"),
    Target("elf-loongarch64", "elf", "loongarch64-linux-gnu", "loongarch64"),
    Target("elf-s390x", "elf", "s390x-linux-gnu", "s390x"),
    Target("elf-sparc64", "elf", "sparcv9-linux-gnu", "sparc64"),
    Target("elf-m68k", "elf", "m68k-linux-gnu", "m68k"),
    Target("elf-ppc32", "elf", "powerpc-linux-gnu", "ppc32"),
    Target("elf-ppc64be", "elf", "powerpc64-linux-gnu", "ppc64be"),
    Target("elf-x64", "elf", "x86_64-linux-gnu", "x86_64"),
    Target("elf-arm64", "elf", "aarch64-linux-gnu", "arm64"),
    Target("elf-riscv64", "elf", "riscv64-linux-gnu", "riscv64"),
    Target("elf-i386", "elf", "i386-linux-gnu", "i386"),
    Target("elf-arm64be", "elf", "aarch64_be-linux-gnu", "arm64be"),
    Target("elf-ppc64le", "elf", "powerpc64le-linux-gnu", "ppc64le"),
    Target("macho-x64", "macho", "x86_64-apple-macos11", "x86_64"),
    Target("macho-arm64", "macho", "arm64-apple-macos11", "arm64"),
    Target("pe-x64", "pe", "x86_64-pc-windows-msvc", "x86_64"),
    Target("pe-arm64", "pe", "aarch64-pc-windows-msvc", "arm64"),
    Target("pe-i386", "pe", "i686-pc-windows-msvc", "i386"),
    Target("wasm32", "wasm", "wasm32", "wasm32"),
    Target("wasm64", "wasm", "wasm64", "wasm64"),
]

BASE = {"constant": 7, "steps": 0, "array": 2, "data": 11,
        "string": "alpha", "helper": False, "call": False, "new_data": False}


def source(state):
    if state.get("fold_candidate"):
        return (f'__attribute__((noinline)) int candidate(int x){{return x*3+{state["constant"]-7};}} '
                'int stable(int); int run(int x){return candidate(x)+stable(x);}')
    if state.get("pure"):
        nops = "nop\\n" * state["steps"]
        if state.get("pointer_addend"):
            addend = state["pointer_addend"]
            return ("extern volatile unsigned long callback; int run(int x) { unsigned long here; "
                    f'__asm__ volatile("{nops}leaq _run{addend:+}(%%rip), %0" : "=r"(here)); '
                    f'return callback == here ? x * 3 + {state["constant"]} : -1; }}\n')
        address_check = "extern int (*volatile callback)(int);" if state.get("pointer") else ""
        value = f'x * 3 + {state["constant"]}'
        if state.get("pointer"):
            value = f"callback == run ? ({value}) : -1"
        return (address_check + f'int run(int x) {{ __asm__ volatile("{nops}"); '
                f'return {value}; }}\n')
    extra = "".join("x = (x * 3 + 1) & 32767;" for _ in range(state["steps"]))
    helper = "__attribute__((noinline)) int added(int x) { return x + 9; }" if state["helper"] else ""
    call = "+ other(x)" if state["call"] else ""
    more = "+ added(x)" if state["helper"] else ""
    new_data = "volatile int fresh = 13;" if state["new_data"] else ""
    new_ref = "+ fresh" if state["new_data"] else ""
    return (f"volatile int values[{state['array']}] = {{{state['data']}, 2}};\n"
            f'volatile const char message[] = "{state["string"]}";\n'
            f"int stable(int); int other(int); {helper} {new_data}\n"
            f"__attribute__((noinline)) int run(int x) {{ {extra} "
            f"return stable(x) + {state['constant']} + values[x & 1] + message[x & 1] {call} {more} {new_ref}; }}\n")


@dataclass(frozen=True)
class Scenario:
    name: str
    edits: tuple = ()
    option: str = ""
    debug: bool = False
    archive: bool = False
    intent: str = "capability-probe"
    changed_files: int = 0
    payload_mib: int = 0
    pure: bool = False
    ballast_mib: int = 0
    pointer: bool = False
    pointer_addend: int = 0
    tail: bool = False
    recover_maps: bool = False
    fold_candidate: bool = False


SCENARIOS = [
    Scenario("partial-growth", (("steps", 80), ("steps", 160)), option="relocatable"),
    Scenario("partial-added-function", (("helper", True),), option="relocatable"),
    Scenario("partial-data-growth", (("array", 8), ("array", 16)), option="relocatable"),
    Scenario("emitted-reloc-growth", (("steps", 80), ("steps", 160)), option="emit-relocs"),
    Scenario("emitted-reloc-added-call", (("call", True),), option="emit-relocs"),
    Scenario("icf-fold-unfold", (("constant", 8), ("constant", 9)), option="icf", fold_candidate=True),
    Scenario("constant", (("constant", 8), ("constant", 9))),
    Scenario("data", (("data", 12), ("data", 13))),
    Scenario("small-growth", (("steps", 1), ("steps", 2))),
    Scenario("pure-growth", (("steps", 1), ("steps", 2)), pure=True),
    Scenario("moved-function-address", (("steps", 80), ("steps", 160)), pure=True, pointer=True, option="classic"),
    Scenario("moved-function-address-positive", (("steps", 80), ("steps", 160)), pure=True, pointer=True, pointer_addend=65536, option="classic"),
    Scenario("moved-function-address-negative", (("steps", 80), ("steps", 160)), pure=True, pointer=True, pointer_addend=-65536, option="classic"),
    Scenario("tail-function-address", (("steps", 80), ("steps", 160)), pure=True, pointer=True, option="classic", tail=True),
    Scenario("tail-address-positive", (("steps", 80), ("steps", 160)), pure=True, pointer=True, pointer_addend=65536, option="classic", tail=True),
    Scenario("tail-address-negative", (("steps", 80), ("steps", 160)), pure=True, pointer=True, pointer_addend=-65536, option="classic", tail=True),
    Scenario("slot-overflow", (("steps", 80), ("steps", 160))),
    Scenario("added-function", (("helper", True),)),
    Scenario("added-call", (("call", True),)),
    Scenario("data-growth", (("array", 8), ("array", 16))),
    Scenario("string-edit", (("string", "omega"), ("string", "a much longer literal"))),
    Scenario("added-data", (("new_data", True),)),
    Scenario("debug-constant", (("constant", 8),), debug=True),
    Scenario("debug-growth", (("steps", 1), ("steps", 2)), debug=True),
    Scenario("archive-constant", (("constant", 8),), archive=True),
    Scenario("archive-added-function", (("helper", True),), archive=True),
    Scenario("icf", (("constant", 8),), option="icf"),
    Scenario("map", (("constant", 8),), option="map", intent="side-output-contract"),
    Scenario("map-recovery", (("constant", 8), ("constant", 9)), option="map", intent="side-output-contract", recover_maps=True),
    Scenario("map-growth", (("steps", 80), ("steps", 160)), option="map", intent="side-output-contract"),
    Scenario("relocatable", (("constant", 8),), option="relocatable"),
    Scenario("content-build-id", (("constant", 8),), option="build-id"),
]

# These are separate from the ordinary edit matrix: deliberately cross source
# policy limits with otherwise shape-preserving changes. The below-limit
# control is essential: a generic patch-proof failure alone proves no cause.
POLICIES = [
    Scenario("policy-128-files", (("constant", 8),), intent="performance-boundary", changed_files=128),
    Scenario("policy-129-files", (("constant", 8),), intent="performance-boundary", changed_files=129),
    Scenario("policy-63MiB", (("constant", 8),), intent="performance-boundary", payload_mib=63),
    Scenario("policy-65MiB", (("constant", 8),), intent="performance-boundary", payload_mib=65),
    Scenario("policy-15MiB", (("constant", 8),), intent="performance-boundary", payload_mib=15),
    Scenario("policy-17MiB", (("constant", 8),), intent="performance-boundary", payload_mib=17),
    Scenario("policy-17MiB-low-share", (("constant", 8),), intent="performance-boundary",
             payload_mib=17, ballast_mib=128),
]


def checked(command, *, env=None, cwd=None):
    result = subprocess.run(list(map(str, command)), env=env, cwd=cwd,
                            capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {command}\n{result.stderr}")
    return result.stdout


def native_run(path, target, nm, *, entry_symbol="_entry", reject_os=False):
    """Run our CRT-free entry in Unicorn. No OS, libraries or dyld required.

    This deliberately covers only self-contained arithmetic/data/call fixtures;
    it is not a general ELF/Mach-O loader or a native platform acceptance test.
    """
    configurations = {
        "x86_64": (uc.UC_ARCH_X86, uc.UC_MODE_64, x86.UC_X86_REG_RSP,
                   x86.UC_X86_REG_RAX, x86.UC_X86_REG_RIP, None),
        "i386": (uc.UC_ARCH_X86, uc.UC_MODE_32, x86.UC_X86_REG_ESP,
                 x86.UC_X86_REG_EAX, x86.UC_X86_REG_EIP, None),
        "arm64": (uc.UC_ARCH_ARM64, uc.UC_MODE_ARM, a64.UC_ARM64_REG_SP,
                  a64.UC_ARM64_REG_X0, a64.UC_ARM64_REG_PC, a64.UC_ARM64_REG_LR),
        "riscv64": (uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV64, rv.UC_RISCV_REG_SP,
                    rv.UC_RISCV_REG_A0, rv.UC_RISCV_REG_PC, rv.UC_RISCV_REG_RA),
    }
    if target.arch not in configurations:
        return None
    arch, mode, sp, ret, pc, lr = configurations[target.arch]
    machine = uc.Uc(arch, mode)
    if reject_os:
        def no_os_service(*_):
            raise RuntimeError("OS services and traps are not emulated")
        machine.hook_add(uc.UC_HOOK_INTR, no_os_service)
        if target.arch in ("x86_64", "i386"):
            for instruction in (x86.UC_X86_INS_SYSCALL, x86.UC_X86_INS_SYSENTER):
                machine.hook_add(uc.UC_HOOK_INSN, no_os_service, None, 1, 0, instruction)
    data = path.read_bytes()
    segments = []
    if target.kind == "elf":
        wide = data[4] == 2
        endian = "<" if data[5] == 1 else ">"
        if wide:
            entry, phoff = struct.unpack_from(endian + "QQ", data, 24)
            size, count = struct.unpack_from(endian + "HH", data, 54)
        else:
            entry, phoff = struct.unpack_from(endian + "II", data, 24)
            size, count = struct.unpack_from(endian + "HH", data, 42)
        for i in range(count):
            at = phoff + i * size
            if struct.unpack_from(endian + "I", data, at)[0] != 1:
                continue
            if wide:
                offset, address, _, filesz, memsz = struct.unpack_from(endian + "QQQQQ", data, at + 8)
            else:
                offset, address, _, filesz, memsz = struct.unpack_from(endian + "IIIII", data, at + 4)
            segments.append((address, memsz, data[offset:offset + filesz]))
    else:
        at = 32
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, size = struct.unpack_from("<II", data, at)
            if command == 0x19:
                address, memsz, offset, filesz = struct.unpack_from("<QQQQ", data, at + 24)
                if memsz:
                    segments.append((address, memsz, data[offset:offset + filesz]))
            at += size
        symbols = checked([nm, "--defined-only", path])
        entry = int(next(line.split()[0] for line in symbols.splitlines()
                         if line.split()[-1] == entry_symbol), 16)
    ranges = []
    for address, size, _ in sorted(segments):
        low, high = address & ~4095, (address + size + 4095) & ~4095
        if ranges and low <= ranges[-1][1]:
            ranges[-1] = (ranges[-1][0], max(high, ranges[-1][1]))
        else:
            ranges.append((low, high))
    for low, high in ranges:
        if high > low:
            machine.mem_map(low, high - low)
    for address, size, payload in segments:
        if payload:
            machine.mem_write(address, payload)
    stack, stop = 0x50000000, 0x70000000
    machine.mem_map(stack, 0x100000)
    machine.mem_map(stop, 4096)
    top = stack + 0x100000 - 0x1008
    machine.reg_write(sp, top)
    if lr:
        machine.reg_write(lr, stop)
    else:
        machine.mem_write(top, stop.to_bytes(4 if target.arch == "i386" else 8, "little"))
    machine.emu_start(entry, stop, count=1_000_000)
    if machine.reg_read(pc) != stop:
        raise RuntimeError("fixture exhausted instruction budget")
    return machine.reg_read(ret) & 0xFFFFFFFF


def classification(verdict, reasons, scenario):
    if verdict != "full":
        return "supported"
    text = " ".join(reasons)
    if "performance policy:" in text or "more than a patch pays for" in text:
        return "performance-policy"
    for prefix, category in [("capacity:", "capacity-limit"), ("capability:", "capability-limit"), ("proof:", "proof-limit"), ("state:", "state-limit")]:
        if prefix in text:
            return category
    if any(s in text for s in ("no compatible cache", "existing output changed", "command line changed",
                                "input manifest", "no incremental state", "no patch snapshot")):
        return "proof-or-state-limit"
    if scenario.intent == "performance-boundary":
        # The JSON names the controlled boundary and preserves the generic
        # diagnostic. A paired below-limit control is required in the report.
        return "performance-boundary-probe"
    # A map scenario can miss in the core patch proof before map handling.
    # Classify the reported reason, rather than assuming the map caused it.
    if any(s in text for s in ("side-output contract:", "PE side outputs changed",
                               "map or base file", "a link map requires")):
        return "side-output-contract"
    if any(s in text for s in ("reserve", "slot", "room", "fit")):
        return "capacity-or-layout-limit"
    return "capability-or-proof-limit"


class Case:
    def __init__(self, args, target, scenario, directory):
        self.args, self.target, self.scenario, self.directory = args, target, scenario, directory
        directory.mkdir(parents=True)
        (directory / "scratch").mkdir()
        self.inputs = [directory / "a.o", directory / "b.o", directory / "entry.o"]
        self.output = directory / "app"
        self.cache = directory / "cache"
        self.commands = directory / "commands.jsonl"
        # Unchanged debug bytes increase the policy's object-byte denominator
        # without tripping the independent large-image state-recording guard.
        ballast = (f'__attribute__((section("__DWARF,__debug_audit"))) '
                   f"volatile const char audit_ballast[{scenario.ballast_mib} * 1024 * 1024] = {{1}};"
                   if scenario.ballast_mib else "")
        if scenario.pointer_addend:
            ballast += ("int run(int); volatile unsigned long callback = "
                        f"(unsigned long)run {scenario.pointer_addend:+};")
        elif scenario.pointer:
            ballast += "int run(int); int (*volatile callback)(int) = run;"
        self.compile("b", ballast + "int stable(int x) { return x * 3; } int other(int x) { return x + 19; }")
        if target.arch == "m68k":
            self.compile("runtime", "__attribute__((optnone)) unsigned __mulsi3(unsigned a,unsigned b){unsigned r=0;while(b){if(b&1)r+=a;a<<=1;b>>=1;}return r;}")
            self.inputs.append(directory / "runtime.o")
        entry = "int run(int); int entry(void) { return run(4); }"
        if target.kind == "pe":
            entry = ("int run(int); int (*volatile audit_function)(int) = run; "
                     "int entry(void) { return audit_function(4); }")
        self.compile("entry", entry)
        self.units = [f"unit{i}" for i in range(scenario.changed_files - 1)]
        self.inputs.extend(directory / f"{name}.o" for name in self.units)
        self.set_state(BASE)
        if scenario.tail:
            self.inputs = self.inputs[1:] + self.inputs[:1]

    def execute(self, command, env=None):
        with self.commands.open("a") as f:
            f.write(json.dumps({"argv": list(map(str, command)),
                                "BALD_CACHE": (env or {}).get("BALD_CACHE")}) + "\n")
        return checked(command, env=env, cwd=self.directory)

    def compile(self, name, contents):
        path = self.directory / f"{name}.c"
        path.write_text(contents)
        flags = [f"--target={self.target.triple}", "-O1", "-ffreestanding", "-fno-stack-protector",
                 "-fno-pic", "-fno-pie", "-ffunction-sections", "-fdata-sections"]
        if self.target.kind == "macho":
            flags += ["-fPIC", "-fvisibility=hidden"]
        if self.scenario.debug:
            flags += ["-g"]
            if self.target.kind == "pe":
                flags += ["-gcodeview"]
        self.execute([self.args.clang, *flags, "-c", path, "-o", self.directory / f"{name}.o"])

    def set_state(self, state):
        contents = source({**state, "pure": self.scenario.pure, "pointer": self.scenario.pointer,
                           "pointer_addend": self.scenario.pointer_addend, "fold_candidate": self.scenario.fold_candidate})
        if self.scenario.payload_mib:
            contents = (f"volatile const char audit_payload[{self.scenario.payload_mib} * 1024 * 1024] "
                        f"= {{{state['constant']}}};\n" + contents.replace(
                            "return stable(x)", "return audit_payload[0] + stable(x)"))
        self.compile("a", contents)
        for name in self.units:
            self.compile(name, f"int {name}(void) {{ return {state['constant']}; }}")
        if self.scenario.archive:
            archive = self.directory / "liba.a"
            self.execute([self.args.ar, "rcs", archive, self.directory / "a.o"])
            self.inputs[0] = archive
        if self.scenario.intent == "performance-boundary" and self.scenario.payload_mib:
            # Isolate size policy from the 25 ms racily-clean timestamp guard.
            # Foreground links deliberately omit hashes for >4 MiB inputs;
            # a freshly compiled large input can otherwise look changed even
            # to the first unchanged control. This is fixture settling, not
            # a measured interval or a change to the linker policy.
            time.sleep(0.075)

    def command(self, scratch):
        target, scenario = self.target, self.scenario
        out = self.directory / "scratch" / "app" if scratch else self.output
        common = [self.args.linker, "--no-fork", "--stats"]
        if target.kind == "elf":
            flags = ["--incremental", "-e", "entry", "-o", out]
            if target.arch == "armeb" and scenario.option != "relocatable":
                flags += ["--be8"]
            flags += {"icf": ["--icf=all"], "map": [f"-Map={out}.map"],
                      "relocatable": ["-r"], "build-id": ["--build-id=sha1"]}.get(scenario.option, [])
        elif target.kind == "macho":
            flags = ["--incremental", "-dylib", "-arch", target.arch,
                     "-platform_version", "macos", "11.0", "11.0", "-o", out,
                     "-install_name", "/audit.dylib"]
            flags += {"icf": ["--icf=all"], "classic": ["-no_fixup_chains"], "map": ["-map", f"{out}.map"], "relocatable": ["-r"]}.get(scenario.option, [])
            if scenario.option == "relocatable":
                flags.remove("-dylib")
        elif target.kind == "pe":
            flags = ["/incremental", "/entry:entry", "/subsystem:console", "/nodefaultlib", f"/out:{out}"]
            flags += {"icf": ["/opt:icf"], "map": [f"/map:{out}.map"]}.get(scenario.option, [])
            if scenario.debug:
                flags += ["/debug:full", f"/pdb:{out}.pdb", "/pdbaltpath:audit.pdb"]
        else:
            common = [self.args.linker, "-flavor", "wasm", "--stats"]
            flags = ["--incremental", "--no-entry", "--export=entry", "-o", out]
            if target.arch == "wasm64":
                flags += ["-mwasm64"]
            flags += {"map": [f"--Map={out}.map"], "relocatable": ["-r"],
                      "build-id": ["--build-id=sha1"], "emit-relocs": ["--emit-relocs"]}.get(scenario.option, [])
        return [*common, *flags, *self.inputs]

    def link(self, label, scratch=False, policy=False):
        command = self.command(scratch)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("BALD_", "WILD_", "RELD_"))}
        env["BALD_CACHE"] = "0" if scratch else str(self.cache)
        if policy:
            # A fresh cache has no reusable image or transformations. Transfer
            # only the adaptive layout policy so its cold plan is comparable.
            fresh = self.directory / "scratch" / "policy-cache"
            for old in fresh.parent.glob("policy-cache*"):
                old.unlink()
            for suffix in (".pe-hot", ".pe-reserve"):
                source = Path(f"{self.cache}{suffix}")
                if source.exists():
                    shutil.copyfile(source, Path(f"{fresh}{suffix}"))
            env["BALD_CACHE"] = str(fresh)
        with self.commands.open("a") as f:
            f.write(json.dumps({"argv": list(map(str, command)), "BALD_CACHE": env["BALD_CACHE"]}) + "\n")
        done = subprocess.run(list(map(str, command)), env=env, cwd=self.directory,
                              capture_output=True, text=True, timeout=120)
        (self.directory / f"{label}.stderr").write_text(done.stderr)
        if done.returncode:
            raise RuntimeError(f"link failed: {command}\n{done.stderr}")
        verdict = "patch" if re.search(r"\bpatch-link:", done.stderr) else (
            "null" if re.search(r"\bnull-link:", done.stderr) else (
                "replan" if "bald: incremental replan:" in done.stderr else "full"))
        reasons = [line for line in done.stderr.splitlines()
                   if "declined:" in line or "fell back" in line or "skipped:" in line or "not recorded" in line]
        return verdict, reasons

    def behavior(self, path):
        if self.scenario.option == "relocatable":
            return None
        if self.target.kind == "pe":
            emulator = self.args.pe
            results = [asdict(emulator.run(path, relocate=relocate)) for relocate in (False, True)]
            if any(result["fault"] for result in results):
                raise RuntimeError(f"PE emulator fault: {results}")
            return results
        if self.target.kind == "wasm":
            js = ("const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));"
                  "console.log(new WebAssembly.Instance(m, {}).exports.entry());")
            return self.execute([self.args.node, "-e", js, path]).strip()
        return native_run(path, self.target, self.args.nm)

    def verify(self, label):
        self.link(f"{label}-scratch", scratch=True)
        scratch = self.directory / "scratch" / "app"
        identical = self.output.read_bytes() == scratch.read_bytes()
        # Re-placing Mach-O/PE patches intentionally have a different layout.
        relink_log = (self.directory / f"{label}.stderr").read_text()
        replanned = "bald: incremental replan:" in relink_log
        policy_identical = identical
        if replanned and self.target.kind == "pe" and not identical:
            verdict, _ = self.link(f"{label}-policy-scratch", scratch=True, policy=True)
            if verdict != "full":
                raise RuntimeError("fresh policy reference unexpectedly reused linking work")
            policy_identical = self.output.read_bytes() == scratch.read_bytes()
        if (self.target.kind in ("elf", "wasm") and not identical) or (replanned and not policy_identical):
            raise RuntimeError("relink differs from scratch bytes under the same layout policy")
        if self.scenario.option == "map":
            actual_map = Path(f"{self.output}.map").read_text()
            expected_map = Path(f"{scratch}.map").read_text().replace(str(scratch), str(self.output))
            if actual_map != expected_map:
                raise RuntimeError("relink map differs from scratch map")
        actual, expected = self.behavior(self.output), self.behavior(scratch)
        if actual != expected:
            raise RuntimeError(f"relink behavior {actual} != scratch {expected}")
        if actual is None and self.target.kind in ("pe", "macho") and not identical:
            raise RuntimeError("different images without a behavioral oracle")
        shutil.copyfile(self.output, self.directory / f"{label}.image")
        return {"byte_identical": identical, "same_policy_byte_identical": policy_identical, "behavior": actual,
                "validation": "scratch-bytes-and-execution" if actual is not None and identical else (
                    "scratch-execution" if actual is not None else "scratch-bytes")}

    def run(self):
        rows = []
        cold, _ = self.link("cold")
        if cold != "full":
            raise RuntimeError("cold control unexpectedly reused output")
        original_map = None
        if self.scenario.option == "map":
            path = Path(f"{self.output}.map")
            original_map = path.read_bytes()
            path.unlink()
        verdict, reasons = self.link("unchanged")
        if original_map is not None and Path(f"{self.output}.map").read_bytes() != original_map:
            raise RuntimeError("unchanged relink did not restore the map")
        rows.append(self.row("unchanged", verdict, reasons))
        states = []
        for key, value in self.scenario.edits:
            states.append((f"{key}-{value}", {**BASE, key: value}))
        states += [("revert", BASE), ("repeat", states[0][1])]
        for index, (label, state) in enumerate(states):
            label = f"{index}-{label}"
            self.set_state(state)
            (self.directory / f"{label}.c").write_text((self.directory / "a.c").read_text())
            if self.scenario.recover_maps:
                map_path = Path(f"{self.output}.map")
                if index % 2:
                    map_path.write_text("externally edited map\n")
                else:
                    map_path.unlink()
            verdict, reasons = self.link(label)
            validation = self.verify(label)
            rows.append({**self.row(label, verdict, reasons), **validation})
            if self.scenario.recover_maps:
                map_path = Path(f"{self.output}.map")
                expected_map = map_path.read_bytes()
                if index % 2:
                    map_path.unlink()
                else:
                    map_path.write_text("external edit before unchanged link\n")
            follow, why = self.link(f"{label}-unchanged")
            if self.scenario.recover_maps and map_path.read_bytes() != expected_map:
                raise RuntimeError("unchanged relink did not restore the current map")
            rows.append(self.row(f"{label}-unchanged", follow, why))
        return rows

    def row(self, step, verdict, reasons):
        log = (self.directory / f"{step}.stderr").read_text()
        match = re.search(r"incremental replan: reused (\d+) chunks \((\d+) bytes; (\d+) relocated\), rebuilt (\d+)", log)
        reuse = dict(zip(("chunks", "bytes", "relocated_chunks", "rebuilt_chunks"), map(int, match.groups()))) if match else None
        if self.args.require_incremental and step.endswith("unchanged") and verdict != "null":
            raise RuntimeError(f"unchanged link did not reuse its image: {step}: {verdict}: {reasons}")
        if self.args.require_incremental and verdict == "full" and not step.endswith("unchanged"):
            raise RuntimeError(f"capability case fell back to full linking: {step}: {reasons}")
        return {"reuse": reuse, "target": self.target.name, "scenario": self.scenario.name, "step": step,
                "verdict": verdict, "category": classification(verdict, reasons, self.scenario),
                "reasons": reasons, "evidence": str(self.directory),
                "object_sizes": {p.name: p.stat().st_size for p in self.directory.glob("*.o")}}


def applicable(target, scenario):
    if scenario.option == "emit-relocs" and target.kind != "wasm":
        return False
    if scenario.tail and target.kind != "macho":
        return False
    if scenario.pointer_addend and target.name != "macho-x64":
        return False
    if scenario.pointer and target.kind != "macho":
        return False
    if target.kind == "pe" and scenario.option in ("relocatable", "build-id"):
        return False
    if target.kind == "macho" and scenario.option == "build-id":
        return False
    if target.kind == "wasm" and scenario.option == "icf":
        return False
    return True


def summary(rows, errors):
    lines = ["Deterministic incremental-link coverage inventory (not a workload fallback rate).",
             "P = patched, R = structural replan, F = full link, N = unchanged/null link; sequences include edit, revert, repeat.",
             "Controls are reported separately. Cold links and scratch links are not counted.", "",
             "target\tscenario\tedit/revert/repeat outcomes\tunchanged controls\tfull-link categories"]
    groups = {}
    for row in rows:
        key = (row["target"], row["scenario"])
        groups.setdefault(key, []).append(row)
    for (target, scenario), group in groups.items():
        controls = [r for r in group if r["step"].endswith("unchanged")]
        edits = [r for r in group if not r["step"].endswith("unchanged")]
        counts = Counter(r["verdict"] for r in controls)
        categories = Counter(r["category"] for r in edits if r["verdict"] == "full")
        sequence = "".join({"patch": "P", "replan": "R", "full": "F", "null": "N"}[r["verdict"]] for r in edits)
        lines.append(f"{target}\t{scenario}\t{sequence}\t{dict(counts)}\t{dict(categories)}")
    lines += ["", f"Recorded outcomes: {dict(Counter(r['verdict'] for r in rows))}",
              f"Errors: {len(errors)}"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("linker", type=Path)
    parser.add_argument("--work", required=True, type=Path, help="new directory; never overwritten")
    parser.add_argument("--target", action="append", choices=[t.name for t in TARGETS])
    parser.add_argument("--scenario", action="append", choices=[s.name for s in SCENARIOS + POLICIES])
    parser.add_argument("--require-incremental", action="store_true", help="fail if an ordinary edit falls back to full linking")
    parser.add_argument("--policy-boundaries", action="store_true", help="run paired policy-limit probes only")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--ar", default="llvm-ar")
    parser.add_argument("--nm", default="llvm-nm")
    parser.add_argument("--node", default="node")
    parser.add_argument("--rounds", type=positive_int, default=1)
    args = parser.parse_args()
    if args.scenario and any(s.startswith("policy-") for s in args.scenario) and not args.policy_boundaries:
        parser.error("policy scenarios require --policy-boundaries")
    args.linker = args.linker.resolve()
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=False)
    args.pe = load_script("pe-emulate.py", "fallback_pe_emulate")
    metadata = {"linker": str(args.linker), "linker_sha256": sha256_file(args.linker),
                "harness_sha256": sha256_file(__file__),
                "revision": checked(["git", "rev-parse", "HEAD"]).strip(),
                "clang": checked([args.clang, "--version"]), "python": sys.version,
                "unicorn": uc.__version__, "argv": sys.argv, "timing": "not measured"}
    (args.work / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    rows, errors = [], []
    for round_index in range(args.rounds):
        for target in TARGETS:
            if args.target and target.name not in args.target:
                continue
            for scenario in POLICIES if args.policy_boundaries else SCENARIOS:
                if args.policy_boundaries:
                    if target.name == "elf-x64":
                        if scenario.payload_mib in (15, 17):
                            continue
                    elif target.name == "macho-arm64":
                        if scenario.payload_mib not in (15, 17):
                            continue
                    else:
                        continue
                if args.scenario and scenario.name not in args.scenario:
                    continue
                if not applicable(target, scenario):
                    continue
                directory = args.work / str(round_index) / target.name / scenario.name
                try:
                    case = Case(args, target, scenario, directory)
                    result = case.run()
                    rows.extend(result)
                    counts = Counter(row["verdict"] for row in result)
                    print(f"{round_index} {target.name} {scenario.name}: {dict(counts)}", flush=True)
                except (RuntimeError, subprocess.TimeoutExpired, uc.UcError) as error:
                    errors.append({"target": target.name, "scenario": scenario.name,
                                   "evidence": str(directory), "error": str(error)})
                    print(f"ERROR {target.name} {scenario.name}: {error}", flush=True)
                (args.work / "results.json").write_text(json.dumps({"rows": rows, "errors": errors}, indent=2) + "\n")
    (args.work / "summary.txt").write_text(summary(rows, errors))
    print(json.dumps({"verdicts": dict(Counter(r["verdict"] for r in rows)),
                      "categories": dict(Counter(r["category"] for r in rows)), "errors": len(errors)}, indent=2))
    return bool(errors) or not rows


if __name__ == "__main__":
    sys.exit(main())
