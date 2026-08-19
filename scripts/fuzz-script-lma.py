#!/usr/bin/env python3
"""Differentially fuzz MEMORY regions and load addresses against GNU ld.

The firmware shape — code in flash, data that RUNS from RAM but is STORED in
flash after the code, a vector table the script writes itself — turns on the
distinction between a section's address and its load address. Nothing about
it can be checked by running the result on the host, and every mistake is
silent: the image links, flashes, and copies the wrong bytes.

So GNU ld is the oracle, and the comparison is exact: the same script and
objects through both linkers must produce the same section addresses, the
same p_paddr on every segment, the same script symbols, and — the thing that
is actually burned — the same `objcopy -O binary` image, byte for byte.

Cases vary the regions, the number of sections and which region each takes
its address and its load address from, alignments, data commands, fills and
NOLOAD.

Usage: python3 scripts/fuzz-script-lma.py [seconds] [seed] [--bald PATH]
"""

import hashlib
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BALD = ROOT / "target" / "release" / "bald"


def candidate_env():
    """Bald's environment for a case, alternating the two binning paths.

    Binning has a serial walk and a parallel classify/fold/scatter, and a
    script goes through either depending on how many sections the link has.
    Fuzz cases are small, so without this only the serial one would ever be
    exercised; BALD_BIN_PATH forces the choice.
    """
    path = "parallel" if random.random() < 0.5 else "serial"
    return dict(os.environ, BALD_CACHE="0", BALD_BIN_PATH=path)


class HarnessError(Exception):
    pass


class Finding(Exception):
    pass


def run(cmd, *, cwd, candidate=False, timeout=30):
    try:
        return subprocess.run(
            [str(part) for part in cmd],
            cwd=cwd,
            env=candidate_env() if candidate else None,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        error = Finding if candidate else HarnessError
        raise error(f"hang: {' '.join(str(part) for part in cmd)}") from exc


def require_success(result, what, *, candidate=False):
    if result.returncode == 0:
        return
    error = Finding if candidate else HarnessError
    stderr = result.stderr.decode("utf-8", "replace")[-2000:]
    raise error(f"{what} failed ({result.returncode}):\n{stderr}")


def write(path, contents):
    Path(path).write_text(contents, encoding="utf-8")


def generate(case, rng):
    """A random firmware-shaped program and the script that places it."""
    chunks = []
    for index in range(rng.randint(2, 5)):
        chunks.append(
            {
                "name": f"chunk_{index}",
                "section": f".fz{index}",
                "align": rng.choice((4, 4, 8, 16, 64)),
                "values": [rng.randint(1, 999) for _ in range(rng.randint(1, 4))],
                # Where it runs, and whether it is stored somewhere else.
                "ram": rng.random() < 0.5,
            }
        )
    lines = ["typedef unsigned long u64;"]
    for c in chunks:
        values = ", ".join(str(v) for v in c["values"])
        lines.append(
            f'__attribute__((section("{c["section"]}"), aligned({c["align"]}), used)) '
            f'int {c["name"]}[{len(c["values"])}] = {{ {values} }};'
        )
    lines.append("void _start(void) { }")
    write(case / "chunks.c", "\n".join(lines) + "\n")

    flash_len = rng.choice((64, 128, 512)) * 1024
    ram_len = rng.choice((32, 64, 128)) * 1024
    script = [
        "MEMORY",
        "{",
        f"  flash (rx) : ORIGIN = 0x08000000, LENGTH = {flash_len}",
        f"  ram  (rwx) : ORIGIN = 0x20000000, LENGTH = {ram_len}",
        "}",
        "_stack_top = ORIGIN(ram) + LENGTH(ram);",
        "SECTIONS",
        "{",
    ]
    # A vector table of the script's own bytes, sometimes with a fill.
    if rng.random() < 0.7:
        fill = rng.choice(("", " =0xff", " =0x00000000"))
        script += [
            "  .vectors : {",
            "    LONG(_stack_top)",
            "    LONG(_start)",
            f"    QUAD(0x{rng.getrandbits(64):016x})",
            f"    . = ALIGN({rng.choice((4, 16, 64))});",
            "    SHORT(0x1234)",
            f"  }} > flash{fill}",
        ]
    script.append("  .text : { *(.text*) } > flash")
    for index, c in enumerate(chunks):
        name = f".out{index}"
        # `: ALIGN(n)` — the spelling that aligns a section INSIDE its
        # region; the pre-colon form is an address, and an address overrides
        # the region (both linkers then reject it as out of range).
        align = rng.choice(("", " ALIGN(16)", " ALIGN(256)"))
        if c["ram"]:
            # Runs from RAM, stored in flash: the case that has a load
            # address of its own.
            script.append(f'  _load{index} = LOADADDR({name});')
            script.append(
                f'  {name} :{align} {{ _start{index} = .; *({c["section"]}) _end{index} = .; }}'
                f" > ram AT> flash"
            )
        else:
            script.append(
                f'  {name} :{align} {{ _start{index} = .; *({c["section"]}) _end{index} = .; }}'
                f" > flash"
            )
    if rng.random() < 0.5:
        script.append("  .bss (NOLOAD) : { *(.bss*) *(COMMON) } > ram")
    script.append("}")
    write(case / "layout.ld", "\n".join(script) + "\n")
    return chunks


def build(case, linker, name, *, candidate=False):
    result = run(
        [
            "gcc",
            "-c",
            "-O1",
            "-fno-pic",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
            "-o",
            "chunks.o",
            "chunks.c",
        ],
        cwd=case,
    )
    require_success(result, "compiling")
    result = run(
        [linker, "-o", f"{name}.out", "-T", "layout.ld", "chunks.o", "-e", "_start"],
        cwd=case,
        candidate=candidate,
    )
    require_success(result, f"linking {name}", candidate=candidate)


def readelf(case, name, *args):
    result = run(["readelf", *args, f"{name}.out"], cwd=case)
    require_success(result, "readelf")
    return result.stdout.decode("utf-8", "replace")


def sections(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("["):
            continue
        body = line.split("]", 1)
        if len(body) != 2:
            continue
        fields = body[1].split()
        if len(fields) < 5:
            continue
        # name, type, address, offset, size — skip the string tables, whose
        # contents legitimately differ (bald and ld order symbols apart).
        if fields[0] in (".symtab", ".strtab", ".shstrtab", ".comment"):
            continue
        # An empty output section carries no bytes and no address anything
        # can depend on; ld drops them, bald keeps the ones its inputs had.
        if len(fields) >= 5 and fields[4] == "000000":
            continue
        out.append(tuple(fields[:5]))
    return out


def segments(text):
    out = []
    for line in text.splitlines():
        fields = line.split()
        if fields[:1] == ["LOAD"]:
            out.append(tuple(fields[1:6]))
    return out


def symbols(text):
    out = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(":"):
            name = fields[7]
            if name.startswith(("_start", "_end", "_load", "_stack")):
                out[name] = fields[1]
    return out


def compare(case):
    for what, extract, args in (
        ("section addresses", sections, ("-SW",)),
        ("load segments", segments, ("-lW",)),
        ("script symbols", symbols, ("-sW",)),
    ):
        gnu = extract(readelf(case, "gnu", *args))
        bald = extract(readelf(case, "bald", *args))
        if gnu != bald:
            raise Finding(f"{what} differ:\n  ld:   {gnu}\n  bald: {bald}")
    # The image that actually gets flashed, laid out by load address.
    for name in ("gnu", "bald"):
        require_success(
            run(["objcopy", "-O", "binary", f"{name}.out", f"{name}.bin"], cwd=case),
            "objcopy",
        )
    a = (case / "gnu.bin").read_bytes()
    b = (case / "bald.bin").read_bytes()
    if a != b:
        where = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        raise Finding(
            f"the flashed image differs at byte {where} "
            f"(ld {len(a)} bytes, bald {len(b)} bytes)"
        )


def fuzz_case(case, bald, rng):
    generate(case, rng)
    build(case, "ld", "gnu")
    build(case, str(bald), "bald", candidate=True)
    compare(case)


def parse_args(argv):
    budget, seed, bald, positional = 60.0, 0, DEFAULT_BALD, []
    index = 1
    while index < len(argv):
        if argv[index] == "--bald":
            index += 1
            if index == len(argv):
                raise SystemExit("--bald requires a path")
            bald = Path(argv[index]).resolve()
        else:
            positional.append(argv[index])
        index += 1
    if positional:
        budget = float(positional[0])
    if len(positional) > 1:
        seed = int(positional[1])
    return budget, seed, bald


def main():
    budget, seed, bald = parse_args(sys.argv)
    for tool in ("gcc", "ld", "objcopy", "readelf"):
        if not shutil.which(tool):
            print(f"skipping LMA fuzzing: no {tool}")
            return 0
    if not bald.exists():
        raise SystemExit(f"build the release binary first ({bald} missing)")
    if os.uname().machine not in ("x86_64", "amd64"):
        print("skipping LMA fuzzing: x86-64 objects required")
        return 0
    probe = subprocess.run(
        [str(bald), "--no-fork", "-T", "/dev/null", "--version"], capture_output=True
    )
    if b"unknown flag: -T" in probe.stderr:
        print("skipping LMA fuzzing: this Bald does not implement SECTIONS")
        return 0

    rng = random.Random(seed)
    work = Path(tempfile.mkdtemp(prefix="bald-script-lma-"))
    failures = work / "failures"
    failures.mkdir()
    cases = 0
    started = time.monotonic()
    try:
        while cases == 0 or time.monotonic() - started < budget:
            case_seed = rng.getrandbits(64)
            case = work / f"case-{cases:06d}"
            case.mkdir()
            try:
                fuzz_case(case, bald, random.Random(case_seed))
            except HarnessError as exc:
                target = failures / f"harness-{case_seed}"
                os.replace(case, target)
                print(f"harness error at case {cases}, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 2
            except Finding as exc:
                digest = hashlib.sha1(str(exc).encode()).hexdigest()[:12]
                target = failures / f"finding-{case_seed}-{digest}"
                os.replace(case, target)
                print(f"[{cases}] finding, seed {case_seed}: {exc}", file=sys.stderr)
                print(f"preserved at {target}", file=sys.stderr)
                return 1
            cases += 1
            shutil.rmtree(case)
    finally:
        if failures.exists() and not any(failures.iterdir()):
            shutil.rmtree(work, ignore_errors=True)
    print(f"{cases} MEMORY/LMA cases — identical to GNU ld")
    return 0


if __name__ == "__main__":
    sys.exit(main())
