"""Architectures and reference linkers for the semantic fuzzers.

A semantic fuzzer builds a program, links it with a reference linker and
with Bald, runs both and compares what they compute. This module supplies
the pieces that change with the target:

  - TARGETS: x86-64 natively, and AArch64, RISC-V, LoongArch and POWER
    (little-endian) through the GNU cross toolchains, run under QEMU user
    mode. scripts/provision-test-env.sh installs them; the LoongArch GCC
    and the `qemu-ARCH` names come from its cross/bin directory.
  - MODES: Bald as `ld` against GNU ld for the target, and Bald as `ld.lld`
    against LLD (the pinned build, scripts/reference_lld.py).
  - A driver directory for `gcc -B`, which makes the compiler driver link
    with the chosen linker under the name that selects its mode.
  - RUNTIME_C, a freestanding `_start` with `report()` and `finish()` that
    write a 64-bit result and exit through each target's system calls, and
    `asm_return()`, a function returning a constant in each target's
    assembly, for fuzzers that write their own sections and bindings.

`add_target_arguments()` gives a fuzzer `--arch` and `--mode`; `pick()`
chooses one of each per case from the installed set.
"""

from __future__ import annotations

import functools
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from fuzz_support import run_cases

ROOT = Path(__file__).resolve().parent.parent

# provision-test-env.sh's qemu-ARCH names and unversioned LoongArch GCC.
if os.environ.get("BALD_TEST_CROSS_BIN"):
    os.environ["PATH"] = os.environ["BALD_TEST_CROSS_BIN"] + os.pathsep + os.environ["PATH"]


@dataclass(frozen=True)
class Target:
    name: str
    triple: str | None
    qemu: str | None = None
    # Flags every compile for this target takes.
    cflags: tuple[str, ...] = field(default_factory=tuple)

    def tool(self, name: str) -> str:
        return f"{self.triple}-{name}" if self.triple else name

    @property
    def cc(self) -> str:
        return self.tool("gcc")

    @property
    def cxx(self) -> str:
        return self.tool("g++")

    @property
    def ar(self) -> str:
        return self.tool("ar")

    @property
    def gnu_ld(self) -> str:
        if not self.triple:
            return shutil.which("ld.bfd") or "ld"
        return f"/usr/{self.triple}/bin/ld"

    @property
    def run(self) -> list[str]:
        """The prefix that runs one of this target's programs."""
        return [self.qemu, "-L", f"/usr/{self.triple}"] if self.qemu else []

    def available(self) -> bool:
        tools = [self.cc, self.ar] + ([self.qemu] if self.qemu else [])
        return all(shutil.which(tool) for tool in tools) and bool(shutil.which(self.gnu_ld))


TARGETS = {
    "x86_64": Target("x86_64", None),
    "aarch64": Target("aarch64", "aarch64-linux-gnu", "qemu-aarch64"),
    "riscv64": Target("riscv64", "riscv64-linux-gnu", "qemu-riscv64"),
    # binutils 2.42's LoongArch assembler points the R_LARCH_ALIGN of a wider
    # alignment at a symbol in the object's first such section; when that is a
    # discarded COMDAT copy, GNU ld refuses the link. Instructions are 4 bytes,
    # so 4-byte alignment needs no such relocation.
    "loongarch64": Target("loongarch64", "loongarch64-linux-gnu", "qemu-loongarch64",
                          ("-falign-functions=4", "-falign-loops=4", "-falign-jumps=4",
                           "-falign-labels=4")),
    "ppc64le": Target("ppc64le", "powerpc64le-linux-gnu", "qemu-ppc64le"),
}

MODES = ("gnu", "lld")
# The program names that select each mode in Bald, whatever BALD_PERSONALITY
# says; GNU ld and LLD answer to them too.
MODE_NAMES = {"gnu": "ld.bfd", "lld": "ld.lld"}


@functools.cache
def reference_lld() -> str:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "reference_lld.py"), "ld.lld"],
        capture_output=True, text=True, check=True).stdout.strip()


def add_target_arguments(argv):
    """Strip `--arch A,B` and `--mode M,N` from ``argv``; return them and the rest.

    Defaults: every installed target and both modes.
    """
    arches, modes, rest = None, None, []
    index = 0
    while index < len(argv):
        if argv[index] in ("--arch", "--mode") and index + 1 < len(argv):
            values = argv[index + 1].split(",")
            if argv[index] == "--arch":
                arches = values
            else:
                modes = values
            index += 2
            continue
        rest.append(argv[index])
        index += 1
    for name in arches or ():
        if name not in TARGETS:
            raise SystemExit(f"unknown --arch {name} (one of {', '.join(TARGETS)})")
    for name in modes or ():
        if name not in MODES:
            raise SystemExit(f"unknown --mode {name} (gnu or lld)")
    targets = [TARGETS[name] for name in (arches or TARGETS) if TARGETS[name].available()]
    if arches and len(targets) != len(arches):
        missing = set(arches) - {target.name for target in targets}
        raise SystemExit(f"--arch {', '.join(sorted(missing))}: toolchain or QEMU missing "
                         "(see scripts/provision-test-env.sh)")
    return targets, list(modes or MODES), rest


def split_arguments(argv):
    """Split ``argv`` into the fuzzer's own and the `--arch`/`--mode` arguments."""
    own, target = [], []
    index = 0
    while index < len(argv):
        if argv[index] in ("--arch", "--mode") and index + 1 < len(argv):
            target += argv[index:index + 2]
            index += 2
        else:
            own.append(argv[index])
            index += 1
    return own, target


def pick(rng, targets, modes):
    return rng.choice(targets), rng.choice(modes)


def driver(case: Path, target: Target, mode: str, linker: str | None, name: str) -> list[str]:
    """Compiler-driver arguments that link with ``linker`` in ``mode``.

    ``linker`` None means the target's GNU ld (gnu) or LLD (lld). A directory
    holding the linker as `ld.bfd` or `ld.lld` goes on `-B`, with the
    `-fuse-ld=` that finds it; Bald picks its mode from that name (as plain
    `ld` it would behave as LLD).
    """
    if linker is None:
        linker = target.gnu_ld if mode == "gnu" else reference_lld()
    directory = case / f"driver-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / MODE_NAMES[mode]
    if not link.exists():
        resolved = Path(linker) if Path(linker).is_absolute() else Path(shutil.which(linker))
        link.symlink_to(resolved)
    return [f"-B{directory}", "-fuse-ld=lld" if mode == "lld" else "-fuse-ld=bfd"]


def direct(case: Path, mode: str, linker: str, name: str) -> str:
    """A path that runs ``linker`` directly in ``mode`` (for `ld -r` and the like)."""
    directory = case / f"direct-{name}"
    directory.mkdir(exist_ok=True)
    link = directory / MODE_NAMES[mode]
    if not link.exists():
        resolved = Path(linker) if Path(linker).is_absolute() else Path(shutil.which(linker))
        link.symlink_to(resolved)
    return str(link)


def reference_linker(target: Target, mode: str) -> str:
    return target.gnu_ld if mode == "gnu" else reference_lld()


# Freestanding startup: `_start` calls `compute()`, writes its 64-bit result
# to stdout and exits 42. Compile it with -ffreestanding -nostdlib.
RUNTIME_C = r"""
typedef unsigned long u64;
static long sys3(long n, long a, long b, long c) {
#if defined(__x86_64__)
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return r;
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
  __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
#elif defined(__riscv)
  register long a7 __asm__("a7") = n, a0 __asm__("a0") = a, a1 __asm__("a1") = b, a2 __asm__("a2") = c;
  __asm__ volatile("ecall" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2) : "memory");
  return a0;
#elif defined(__loongarch__)
  register long a7 __asm__("$a7") = n, a0 __asm__("$a0") = a, a1 __asm__("$a1") = b, a2 __asm__("$a2") = c;
  __asm__ volatile("syscall 0" : "+r"(a0) : "r"(a7), "r"(a1), "r"(a2)
                   : "memory", "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8");
  return a0;
#elif defined(__powerpc64__)
  register long r0 __asm__("r0") = n, r3 __asm__("r3") = a, r4 __asm__("r4") = b, r5 __asm__("r5") = c;
  __asm__ volatile("sc" : "+r"(r3), "+r"(r0), "+r"(r4), "+r"(r5) :
                   : "cr0", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "memory");
  return r3;
#else
#error "no system call sequence for this target"
#endif
}
#if defined(__x86_64__)
enum { SYS_write = 1, SYS_exit = 60 };
#elif defined(__powerpc64__)
enum { SYS_write = 4, SYS_exit = 1 };
#else
enum { SYS_write = 64, SYS_exit = 93 };
#endif
void report(u64 value) { sys3(SYS_write, 1, (long)&value, 8); }
__attribute__((noreturn)) void finish(int code) { for (;;) sys3(SYS_exit, code, 0, 0); }
extern u64 compute(void);
#if defined(__x86_64__)
/* Entered with %rsp 16-byte aligned; C code expects the alignment a call
   leaves, so realign and call in. The other targets' entry state is what
   their C code expects already. */
__attribute__((noreturn, used)) static void start_c(void) { report(compute()); finish(42); }
__asm__(".pushsection .text\n.globl _start\n.type _start,@function\n_start:\n"
        "  xor %ebp, %ebp\n  and $-16, %rsp\n  call start_c\n  hlt\n.popsection\n");
#elif defined(__riscv)
/* The linker relaxes accesses near __global_pointer$ to gp-relative ones;
   startup code sets gp, outside relaxation itself. Weak: a script that
   defines no global pointer gets no such relaxation, and gp may stay 0. */
__attribute__((noreturn, used)) static void start_c(void) { report(compute()); finish(42); }
__asm__(".pushsection .text\n.globl _start\n.type _start,@function\n_start:\n"
        ".weak __global_pointer$\n"
        ".option push\n.option norelax\n  lla gp, __global_pointer$\n.option pop\n"
        "  call start_c\n.popsection\n");
#else
void _start(void) { report(compute()); finish(42); }
#endif
"""

FREESTANDING = ("-ffreestanding", "-nostdlib", "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables")


def asm_return(target: Target, value: int) -> str:
    """Instructions that return the 32-bit ``value`` as an int and come back."""
    value &= 0xFFFFFFFF
    low, high = value & 0xFFFF, value >> 16
    return {
        "x86_64": f"  mov ${value}, %eax\n  ret\n",
        "aarch64": f"  mov w0, #{low}\n  movk w0, #{high}, lsl #16\n  ret\n",
        "riscv64": f"  li a0, {value - (1 << 32) if value >> 31 else value}\n  ret\n",
        "loongarch64": f"  li.w $a0, {value - (1 << 32) if value >> 31 else value}\n  jr $ra\n",
        "ppc64le": f"  lis 3, {high - (1 << 16) if high >> 15 else high}\n  ori 3, 3, {low}\n  blr\n",
    }[target.name]


def decode_report(stdout: bytes) -> int | None:
    """The value `report()` wrote, or None when it wrote something else."""
    if len(stdout) != 8:
        return None
    return int.from_bytes(stdout, "little")


def run_target_cases(label, prefix, budget, seed, bald, argv, action, finding, harness,
                     *, tools=("gcc", "ar", "readelf")):
    """Run ``action(case, bald, rng, target, mode)`` per case until ``budget``.

    ``argv`` is what follows the fuzzer's own arguments' parse: `--arch` and
    `--mode`, as add_target_arguments() takes them. A case that writes a
    manifest.json with `gc_sections` is counted as such.
    """
    targets, modes, rest = add_target_arguments(argv)
    if rest:
        raise SystemExit(f"unexpected arguments: {' '.join(rest)}")
    targets = [t for t in targets if all(shutil.which(t.tool(tool)) for tool in tools)]
    if not targets:
        print(f"skipping {label} fuzzing: no target has {', '.join(tools)}")
        return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    tally = {}

    def fuzz_one(case, rng):
        target, mode = pick(rng, targets, modes)
        action(case, bald, rng, target, mode)
        for key in (target.name, mode):
            tally[key] = tally.get(key, 0) + 1
        manifest = case / "manifest.json"
        if manifest.exists():
            record = json.loads(manifest.read_text())
            if record.get("gc_sections"):
                tally["gc-sections"] = tally.get("gc-sections", 0) + 1
            for state, reached in record.get("coverage", {}).items():
                if reached and not state.startswith(("arch_", "mode_")):
                    tally[state] = tally.get(state, 0) + 1

    status, cases = run_cases(prefix, budget, seed, fuzz_one, finding, harness)
    if status:
        return status
    print(f"{cases} {label} cases — clean "
          f"[{', '.join(f'{key} {count}' for key, count in sorted(tally.items()))}]")
    return 0


def asm_sum_words(target: Target, name: str, symbols, bias: int) -> str:
    """The body, after ``name``'s label, of a function returning the sum of
    the 32-bit words at ``symbols`` plus ``bias`` (0..65535), as an int.

    It addresses the words as a non-PIC function in a static executable does;
    on POWER it sets up its TOC pointer like any global entry point.
    """
    loads = {
        "x86_64": lambda i, s: f"  {'mov' if i == 0 else 'add'} {s}(%rip), %eax\n",
        "aarch64": lambda i, s: (f"  adrp x1, {s}\n  ldr w2, [x1, :lo12:{s}]\n"
                                 + ("  mov w0, w2\n" if i == 0 else "  add w0, w0, w2\n")),
        "riscv64": lambda i, s: (f"  lw t1, {s}\n"
                                 + ("  mv a0, t1\n" if i == 0 else "  addw a0, a0, t1\n")),
        "loongarch64": lambda i, s: (f"  la.pcrel $t0, {s}\n  ld.w $t1, $t0, 0\n"
                                     + ("  move $a0, $t1\n" if i == 0
                                        else "  add.w $a0, $a0, $t1\n")),
        "ppc64le": lambda i, s: (f"  addis 9, 2, {s}@toc@ha\n  lwz 10, {s}@toc@l(9)\n"
                                 + ("  mr 3, 10\n" if i == 0 else "  add 3, 3, 10\n")),
    }[target.name]
    body = "".join(loads(i, symbol) for i, symbol in enumerate(symbols))
    tail = {
        "x86_64": f"  add ${bias}, %eax\n  ret\n",
        "aarch64": f"  mov w2, #{bias}\n  add w0, w0, w2\n  ret\n",
        "riscv64": f"  li t1, {bias}\n  addw a0, a0, t1\n  ret\n",
        "loongarch64": f"  li.w $t1, {bias}\n  add.w $a0, $a0, $t1\n  jr $ra\n",
        "ppc64le": f"  addi 3, 3, {bias}\n  extsw 3, 3\n  blr\n",
    }[target.name]
    if target.name == "ppc64le":
        prologue = (f"0:\n  addis 2, 12, .TOC.-0b@ha\n  addi 2, 2, .TOC.-0b@l\n"
                    f"  .localentry {name}, .-{name}\n")
        return prologue + body + tail
    return body + tail
