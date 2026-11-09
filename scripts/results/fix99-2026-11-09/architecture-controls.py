#!/usr/bin/env python3
"""Cross-check complex SUBALIGN replay and preserved optional relaxation."""
import os
from pathlib import Path
import subprocess
import shutil
import tempfile

root = Path(tempfile.mkdtemp(prefix="bald-fix99-subalign-control-"))
sources = {
    "riscv64": ("+c,+relax", 2, "call f", "ret", "nop"),
    "loongarch64": ("+relax", 4, "la.local $a0, g", "ret", "nop"),
}
linkers = [("reference-lld23", str(Path("target/reference-lld/a4af03bf3aa012ec/ld.lld").absolute()))]
if os.environ.get("BALD_EXE"):
    for personality in ("ld", "ld.lld"):
        directory = root / personality
        directory.mkdir()
        link = directory / personality
        link.symlink_to(Path(os.environ["BALD_EXE"]).resolve())
        linkers.append(("bald-" + personality, str(link)))
for arch, (attributes, alignment, first, ret, nop) in sources.items():
    source = root / (arch + ".s")
    source.write_text(
        f'.section .text.a,"ax",@progbits\n.globl _start\n_start:\n {first}\n {ret}\n'
        f'.section .text.b,"ax",@progbits\nf:\n {nop}\n .p2align 4\n.globl g\ng: {ret}\n'
        f'.section .text.c,"ax",@progbits\n {nop}\n .p2align 4\n.globl h\nh: {ret}\n'
    )
    obj = source.with_suffix(".o")
    subprocess.run(["llvm-mc", "-filetype=obj", "-triple", arch, "-mattr=" + attributes,
                    str(source), "-o", str(obj)], check=True)
    for body in (". = ALIGN(8); LONG(0);", ". = . + 4; LONG(0);"):
        script = root / (arch + ".ld")
        script.write_text(
            "SECTIONS { . = 0x10000; .text : SUBALIGN(" + str(alignment)
            + ") { *(.text.a) " + body + " *(.text.b) . = ALIGN(16); *(.text.c) } }\n"
        )
        arch_linkers = linkers + ([("reference-gnu244", gnu)] if (gnu := shutil.which(arch + "-linux-gnu-ld")) else [])
        for label, linker in arch_linkers:
            image = root / (arch + "-" + label)
            subprocess.run([linker, "-T", str(script), str(obj), "-o", str(image)], check=True,
                           env={**os.environ, "BALD_CACHE": "0"})
            syms = subprocess.check_output(["llvm-nm", str(image)], text=True)
            values = {parts[2]: int(parts[0], 16) for line in syms.splitlines()
                      if len(parts := line.split()) == 3}
            assert values["g"] % 16 == 0 and values["h"] % 16 == 0, (label, arch, values)
            text = subprocess.check_output(["llvm-objdump", "-d", "--no-show-raw-insn", str(image)], text=True)
            start = text.split("<_start>:", 1)[1].strip().splitlines()[0]
            assert "auipc" not in start and "pcalau12i" not in start, (label, arch, start)
            print(label, arch, body, hex(values["g"]), hex(values["h"]), start.strip())
print("controls passed:", root)
