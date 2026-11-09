"""Shared pieces of the symbolizing differential fuzzers (fuzz-symbolized-*.py).

Linkers lay the same inputs out differently, so comparing bytes or section
tables mostly reports noise. These fuzzers compare what the outputs *mean*:
random objects carry probe tables of relocated words (and, on x86-64, code
that loads addresses), and after each link every probe is decoded and mapped
back to `symbol+offset` (or a merged string's contents). Two linkers agree
exactly when they resolve every probe to the same place.

Generated names are unique per object (`l<obj>_<sec>_<n>` locals, `g<n>`
globals, `w<n>` weak, `c<n>` COMDAT, `m<n>` commons, `probe<obj>` tables), and
addends stay inside the target's size, so the symbolization does not depend
on padding or section order.
"""

import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))


def default_bald():
    """The newest-looking bald build: --bald overrides this."""
    for profile in ("ci-test", "release", "debug"):
        candidate = ROOT / "target" / profile / "bald"
        if candidate.is_file():
            return candidate
    raise SystemExit("no target/{ci-test,release,debug}/bald: build bald or pass --bald")


def reference_lld(flavor):
    """The pinned reference LLD under `flavor` (ld.lld, lld-link, ld64.lld)."""
    import reference_lld as reference  # noqa: E402

    return reference.reference_lld_dir() / flavor


def shell(command, cwd):
    return subprocess.run(command, shell=True, cwd=cwd, capture_output=True, text=True)


def driver_dir(case, bald, names):
    """Symlinks to bald under each personality name, in the case directory."""
    for name in names:
        link = Path(case) / name
        if not link.exists():
            link.symlink_to(bald)


def failure(result):
    """A link failure as one comparable line (warnings dropped)."""
    lines = [line for line in result.stderr.strip().split("\n") if "warning" not in line]
    return "FAIL:" + " ".join(lines)[:200]


def compare(reference, candidate, keys, ignore=lambda _key, _ref, _cand: False):
    """Per-probe-table differences between two `probes()` results."""
    if isinstance(reference, str) or isinstance(candidate, str):
        if isinstance(reference, str) != isinstance(candidate, str):
            return [("rc", reference if isinstance(reference, str) else "ok",
                     candidate if isinstance(candidate, str) else "ok")]
        return []
    found = []
    for key in keys:
        a, b = reference.get(key), candidate.get(key)
        if a == b:
            continue
        if isinstance(a, list) and isinstance(b, list):
            diffs = [(i, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y and not ignore(key, x, y)]
        else:
            diffs = [(a, b)]
        if diffs:
            found.append((key, diffs[:5]))
    return found


# ---------------------------------------------------------------- ELF objects

class ElfTarget:
    """How to write and read probes for one ELF target."""

    def __init__(self, triple, word, endian, gnu_ld=None, mc_flags="", code=False, percent_types=False):
        self.triple, self.word, self.endian = triple, word, endian
        self.gnu_ld, self.mc_flags, self.code = gnu_ld, mc_flags, code
        self.percent_types = percent_types


ELF_TARGETS = {
    "x86_64": ElfTarget("x86_64-linux-gnu", 8, "<", "ld", code=True),
    "aarch64": ElfTarget("aarch64-linux-gnu", 8, "<", "aarch64-linux-gnu-ld"),
    "riscv64": ElfTarget("riscv64-linux-gnu", 8, "<", "riscv64-linux-gnu-ld", "-mattr=+relax"),
    "riscv32": ElfTarget("riscv32-linux-gnu", 4, "<"),
    "i386": ElfTarget("i386-linux-gnu", 4, "<"),
    "arm": ElfTarget("armv7-linux-gnueabihf", 4, "<", percent_types=True),
    "ppc64le": ElfTarget("powerpc64le-linux-gnu", 8, "<"),
    "ppc64": ElfTarget("powerpc64-linux-gnu", 8, ">"),
    "s390x": ElfTarget("s390x-linux-gnu", 8, ">"),
    "loongarch64": ElfTarget("loongarch64-linux-gnu", 8, "<"),
    "sparc64": ElfTarget("sparcv9-linux-gnu", 8, ">"),
}

PROBE_NAME = re.compile(r"^(l\d+_\d+_\d+|g\d+|w\d+|c\d+|m\d+|c?probe\d+(_end)?)$")


def _bytes(rng, size):
    return " .byte " + ",".join(str(rng.randint(0, 255)) for _ in range(size)) + "\n"


def elf_objects(rng, nobj, target):
    """Assembly for `nobj` objects, and the code-probe kinds per object."""
    names_g = [f"g{i}" for i in range(rng.randint(5, 25))]
    weak_names = [f"w{i}" for i in range(rng.randint(2, 8))]
    comdats = [f"c{i}" for i in range(rng.randint(1, 5))]
    commons = [f"m{i}" for i in range(rng.randint(0, 5))]
    definer = {name: rng.randrange(nobj) for name in names_g}
    weak_definers = {name: [o for o in range(nobj) if rng.random() < 0.4] for name in weak_names}
    sizes, defined_comdats, objects, code = {}, set(), {}, {}
    flags = {"data": '"aw",@progbits', "rodata": '"a",@progbits', "text": '"ax",@progbits', "bss": '"aw",@nobits'}
    for o in range(nobj):
        text, locals_ = [".text\n"], []
        for s in range(rng.randint(1, 4)):
            kind = rng.choice(list(flags))
            align = rng.choice([1, 4, 16]) if kind == "text" else rng.choice([1, 2, 4, 8, 16, 32, 4096])
            text.append(f".section .{kind}.o{o}s{s},{flags[kind]}\n.p2align {align.bit_length() - 1}\n")
            for k in range(rng.randint(1, 4)):
                name, size = f"l{o}_{s}_{k}", rng.randint(1, 40)
                locals_.append(name)
                sizes[name] = size
                body = f" .zero {size}\n" if kind == "bss" else _bytes(rng, size)
                kind_name = "function" if kind == "text" else "object"
                text.append(f"{name}:\n{body} .size {name}, {size}\n .type {name}, @{kind_name}\n")
            for name in [n for n, d in definer.items() if d == o and rng.random() < 0.6]:
                visibility = rng.choice(["", "", "", ".hidden", ".protected"])
                size = rng.randint(1, 24)
                sizes[name] = size
                body = f" .zero {size}\n" if kind == "bss" else _bytes(rng, size)
                text.append(f".globl {name}\n{visibility + ' ' + name if visibility else ''}\n{name}:\n{body} .size {name}, {size}\n")
                definer[name] = None
        for name, d in definer.items():
            if d == o:
                sizes[name] = 8
                text.append(f".data\n.globl {name}\n{name}: .quad {rng.randint(0, 1 << 40)}\n .size {name}, 8\n")
                definer[name] = None
        for name in weak_names:
            text.append(f".weak {name}\n")
            sizes[name] = 4
            if o in weak_definers[name]:
                text.append(f".data\n{name}: .long {o}\n .size {name}, 4\n")
        for name in comdats:
            sizes.setdefault(name, 8)
            if rng.random() < 0.5 or (o == nobj - 1 and name not in defined_comdats):
                defined_comdats.add(name)
                text.append(f'.section .data.{name},"awG",@progbits,{name},comdat\n'
                            f".globl {name}\n.weak {name}\n{name}: .quad {len(name)}\n .size {name}, 8\n")
        for name in commons:
            if rng.random() < 0.4 or (o == nobj - 1 and name not in sizes):
                size = rng.choice([4, 8, 16, 64])
                sizes[name] = min(sizes.get(name, 1 << 30), size)
                text.append(f".comm {name},{size},{rng.choice([4, 8, 16])}\n")
        strings = []
        if rng.random() < 0.7:
            text.append('.section .rodata.str1.1,"aMS",@progbits,1\n')
            for k in range(rng.randint(1, 4)):
                value = rng.choice(["abc", "bc", "hello", "lo", "xyz", "c", "hellohello"])
                text.append(f'.Ls{o}_{k}: .asciz "{value}"\n')
                strings.append((f".Ls{o}_{k}", len(value)))
        word = ".quad" if target.word == 8 else ".long"
        text.append(f'.section .data.probe{o},"aw",@progbits\n.p2align 3\n.globl probe{o}\nprobe{o}:\n')
        targets = locals_ + names_g + weak_names + comdats + commons + [f"probe{p}" for p in range(nobj)]
        for _ in range(rng.randint(5, 25)):
            if strings and rng.random() < 0.2:
                label, length = rng.choice(strings)
                text.append(f" {word} {label}+{rng.randint(0, length)}\n")
                continue
            name = rng.choice(targets)
            size = sizes.get(name, 0)
            addend = rng.randrange(size) if 0 < size < (1 << 30) and rng.random() < 0.4 else 0
            text.append(f" {word} {name}+{addend}\n")
        text.append(f".globl probe{o}_end\nprobe{o}_end:\n.weak wundef0\n")
        if target.code:
            text.append(f'.section .text.cprobe{o},"ax",@progbits\n.globl cprobe{o}\ncprobe{o}:\n')
            kinds = []
            for _ in range(rng.randint(3, 12)):
                name = rng.choice(targets + ["wundef0"])
                name = "probe0" if name.startswith("probe") else name
                kind = rng.choice(["lea", "got", "abs"])
                text.append({"lea": f" lea {name}(%rip), %rax\n", "got": f" mov {name}@GOTPCREL(%rip), %rax\n",
                             "abs": f" movabs ${name}, %rax\n"}[kind])
                kinds.append(kind)
            text.append(f".globl cprobe{o}_end\ncprobe{o}_end:\n")
            code[o] = kinds
        source = "".join(text)
        if target.percent_types:
            for kind in ("function", "object", "progbits", "nobits"):
                source = source.replace("@" + kind, "%" + kind)
        objects[f"o{o}"] = source
    return objects, code


def _elf_image(path):
    data = Path(path).read_bytes()
    out = subprocess.run(["llvm-readelf", "-SsW", str(path)], capture_output=True, text=True).stdout
    sections = [(m.group(1), m.group(2), int(m.group(3), 16), int(m.group(4), 16), int(m.group(5), 16), m.group(6))
                for m in re.finditer(r"\[\s*\d+\]\s+(\S*)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+\S+\s+(\S*)", out)]
    symbols, by_name = [], {}
    for line in out.split("\n"):
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":") and fields[0][:-1].isdigit() and fields[6] != "UND":
            name = fields[7]
            if PROBE_NAME.match(name):
                value = int(fields[1], 16)
                size = int(fields[2]) if fields[2].isdigit() else int(fields[2], 16)
                symbols.append((value, size, name))
                by_name.setdefault(name, value)
    return data, sections, sorted(symbols), by_name


def _elf_read(image, address, length):
    data, sections, _, _ = image
    for _name, kind, base, offset, size, flags in sections:
        if "A" in flags and base <= address < base + size:
            return b"\0" * length if kind == "NOBITS" else data[offset + address - base: offset + address - base + length]
    return None


def _elf_symbolize(image, value):
    data, sections, symbols, _ = image
    if value == 0:
        return "0"
    best = None
    for base, size, name in symbols:
        if name.endswith("_end") or not base <= value < base + max(size, 1):
            continue
        if best is None or base > best[0] or (base == best[0] and name < best[1]):
            best = (base, name)
    if best:
        return f"{best[1]}+{value - best[0]}"
    section = next((s for s in sections if "A" in s[5] and s[2] <= value < s[2] + s[4]), None)
    if section and section[0].startswith(".rodata"):
        return "str:" + (_elf_read(image, value, 16) or b"").split(b"\0")[0].decode("latin1")
    return f"?{section[0] if section else 'unmapped'}"


def elf_probes(path, nobj, target, code):
    """Every probe of an ELF output, symbolized: {obj: [...], 'c<obj>': [...]}."""
    image = _elf_image(path)
    by_name = image[3]
    result = {}
    form = target.endian + ("Q" if target.word == 8 else "I")
    for o in range(nobj):
        if f"probe{o}" not in by_name:
            result[o] = "missing"
            continue
        words = []
        for address in range(by_name[f"probe{o}"], by_name[f"probe{o}_end"], target.word):
            raw = _elf_read(image, address, target.word)
            words.append(_elf_symbolize(image, struct.unpack(form, raw)[0]) if raw else "unreadable")
        result[o] = words
        if f"cprobe{o}" in by_name and o in code:
            address, decoded = by_name[f"cprobe{o}"], []
            for kind in code[o]:
                length = 10 if kind == "abs" else 7
                raw = _elf_read(image, address, length)
                value = None
                if kind == "abs":
                    value = struct.unpack("<Q", raw[2:10])[0]
                elif raw[1] == 0x8D:  # lea, or a relaxed GOT load
                    value = (address + 7 + struct.unpack("<i", raw[3:7])[0]) & (2**64 - 1)
                elif raw[1] == 0x8B:  # GOT load kept: read the slot
                    slot = _elf_read(image, address + 7 + struct.unpack("<i", raw[3:7])[0], 8)
                    value = struct.unpack("<Q", slot)[0] if slot else None
                elif raw[1] == 0xC7:  # GNU's non-PIC mov $imm32
                    value = struct.unpack("<i", raw[3:7])[0] & (2**64 - 1)
                decoded.append(_elf_symbolize(image, value) if value is not None else "undecodable:" + raw.hex())
                address += length
            result[f"c{o}"] = decoded
    return result


def new_case(work, name):
    case = Path(work) / name
    shutil.rmtree(case, ignore_errors=True)
    case.mkdir(parents=True)
    return case


def seeds(args):
    """Seeds to run: --seeds of them, or as many as fit the time budget."""
    import time
    deadline = time.monotonic() + args.budget if args.budget else None
    count = args.seeds if args.seeds is not None else (1 << 30 if deadline else 50)
    for seed in range(args.seed, args.seed + count):
        if deadline and time.monotonic() > deadline:
            return
        yield seed


def resolve_seed(args):
    """The positional seed (the sweep convention) wins over --seed."""
    if args.seed_arg is not None:
        args.seed = args.seed_arg
    return args


def require_tools(*tools):
    """Skip (exit 0, as the sweeps expect) when a tool is missing."""
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        print(f"skipping: {', '.join(missing)} not found")
        sys.exit(0)


def time_arguments(parser):
    parser.add_argument("budget", nargs="?", type=float, default=None, help="seconds to run (the sweep convention)")
    parser.add_argument("seed_arg", nargs="?", type=int, default=None, metavar="seed", help="first seed")
    return parser


def common_arguments(parser):
    time_arguments(parser)
    parser.add_argument("--bald", type=Path, default=None, help="bald executable (default: target/{ci-test,release,debug}/bald)")
    parser.add_argument("--seed", type=int, default=random.randrange(1 << 20), help="first seed")
    parser.add_argument("--seeds", type=int, default=None, help="number of seeds (default 50, or unbounded with a time budget)")
    parser.add_argument("--work", type=Path, default=Path(os.environ.get("TMPDIR", "/tmp")) / "bald-fuzz-probes",
                        help="case directories; disagreeing cases are kept here")
    return parser
