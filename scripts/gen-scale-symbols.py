#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Generate one ELF assembly input with a very large exported symbol table.

The fixture is shared by the scale differential and PGO training.  Most
symbols are ordinary aliases into .text; a small tail deliberately exercises
the general fallback cases that coexist with the giant-table fast path.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path


DEFAULT_SYMBOLS = 262_144


def write_fixture(path: Path, symbols: int) -> None:
    if symbols < 1:
        raise ValueError("--symbols must be positive")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="ascii") as out:
        out.write(
            ".text\n"
            ".globl _start\n"
            ".type _start,@function\n"
            "_start:\n"
            "    mov $60,%rax\n"
            "    mov $42,%rdi\n"
            "    syscall\n"
            ".size _start,.-_start\n"
            "\n"
            ".globl scale_probe\n"
            ".type scale_probe,@function\n"
            "scale_probe:\n"
            "    mov $42,%eax\n"
            "    ret\n"
            ".size scale_probe,.-scale_probe\n"
            "\n"
        )
        for index in range(symbols):
            name = f"scale_symbol_{index:06d}"
            # Periodic weak definitions cover binding preservation without
            # changing the otherwise uniform direct-placement shape.
            directive = ".weak" if index % 4096 == 0 else ".globl"
            out.write(f"{directive} {name}\n.set {name},scale_probe\n")
        out.write(
            "\n"
            ".section .tdata,\"awT\",@progbits\n"
            ".globl scale_tls\n"
            ".type scale_tls,@tls_object\n"
            "scale_tls:\n"
            "    .long 7\n"
            ".size scale_tls,.-scale_tls\n"
            "\n"
            ".comm scale_common,16,16\n"
            ".globl scale_absolute\n"
            ".set scale_absolute,0x1234\n"
            "\n"
            ".section .rodata.str1.1,\"aMS\",@progbits,1\n"
            ".globl scale_merge\n"
            ".type scale_merge,@object\n"
            "scale_merge:\n"
            "    .asciz \"scale-merge\"\n"
            ".size scale_merge,.-scale_merge\n"
            "\n"
            ".text\n"
            ".type scale_resolver,@function\n"
            "scale_resolver:\n"
            "    mov scale_probe@GOTPCREL(%rip),%rax\n"
            "    ret\n"
            ".size scale_resolver,.-scale_resolver\n"
            ".globl scale_ifunc\n"
            ".type scale_ifunc,@gnu_indirect_function\n"
            ".set scale_ifunc,scale_resolver\n"
            ".weak scale_weak_undefined\n"
            ".section .note.GNU-stack,\"\",@progbits\n"
        )
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--symbols", type=int, default=DEFAULT_SYMBOLS)
    args = parser.parse_args()
    write_fixture(args.output, args.symbols)
    print(f"generated {args.symbols} ordinary globals in {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
