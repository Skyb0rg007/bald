#!/usr/bin/env python3
"""Verify high-site/low-target AArch64 GOT reach against the two frozen trees."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

START = """.text
.globl _start
.type _start,%function
_start:
 adrp x0, :got:far
 ldr x0, [x0, :got_lo12:far]
 movz x1, #:abs_g3:far
 movk x1, #:abs_g2_nc:far
 movk x1, #:abs_g1_nc:far
 movk x1, #:abs_g0_nc:far
 cmp x0, x1
 cset x0, ne
 mov x8, #93
 svc #0
"""
HIGH = """SECTIONS {
 . = 0x200000000;
 .text : { *(.text) }
 . = ALIGN(0x10000);
 .got : { *(.got*) }
 .data : { *(.data) }
 .bss : { *(.bss) }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="exact 4864b8ef41 binary")
    parser.add_argument("--before", required=True, help="exact bb60f0066a binary")
    parser.add_argument("--after", help="optional repaired binary")
    args = parser.parse_args()
    logs = []
    with tempfile.TemporaryDirectory(prefix="bald-a64-inverse-") as temporary:
        root = Path(temporary)
        for name, source in [("start.s", START), ("local.s", ".local huge\nhuge = 0x200000000\n.text\nnop\n"),
                             ("native.s", ".globl far\nfar = 0x100000\n"), ("high.ld", HIGH),
                             ("low.ld", "far = 0x100000;\n")]:
            (root / name).write_text(source)
        def run(command):
            result = subprocess.run(command, cwd=root, env={**os.environ, "BALD_CACHE": "0"},
                                    capture_output=True, text=True)
            logs.append({"command": command, "exit": result.returncode,
                         "stdout": result.stdout, "stderr": result.stderr})
            return result
        for source in ["start", "local", "native"]:
            assert run(["aarch64-linux-gnu-as", source + ".s", "-o", source + ".o"]).returncode == 0
        linkers = [("GNU", "aarch64-linux-gnu-ld"), ("4864", args.baseline), ("bb60", args.before)]
        if args.after:
            linkers.append(("after", args.after))
        for case, extra in [("script", ["low.ld"]), ("native", ["native.o"])]:
            for label, linker in linkers:
                output = f"{case}-{label}.out"
                result = run([linker, "-static", "-e", "_start", "start.o", "local.o", "-T", "high.ld",
                              *extra, "-o", output])
                if label == "bb60":
                    assert result.returncode != 0 and "GOT page out of" in result.stderr, result
                else:
                    assert result.returncode == 0, result
                    assert run(["qemu-aarch64", str(root / output)]).returncode == 0
    print(json.dumps({"baseline_source": "4864b8ef41", "before_source": "bb60f0066a",
                      "cases": 2, "commands": logs}, indent=2))


if __name__ == "__main__":
    main()
