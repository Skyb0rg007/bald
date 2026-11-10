#!/usr/bin/env python3
"""Run the 12 AArch64 GOT fixtures through real GNU ld and pinned LLD."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gnu", default="aarch64-linux-gnu-ld")
    parser.add_argument("--lld", required=True)
    args = parser.parse_args()
    source = runpy.run_path(str(Path(__file__).with_name("inverse-repro.py")))
    logs = []
    with tempfile.TemporaryDirectory(prefix="bald-a64-reference-") as temporary:
        root = Path(temporary)
        def run(command):
            result = subprocess.run(command, cwd=root, env={**os.environ, "BALD_CACHE": "0"},
                                    capture_output=True, text=True)
            logs.append({"command": command, "exit": result.returncode,
                         "stdout": result.stdout, "stderr": result.stderr})
            assert result.returncode == 0, result
            return result
        assert "LLD 23.1.1" in run([args.lld, "--version"]).stdout
        run([args.gnu, "--version"])
        for name, text in [
            ("start.s", source["START"]),
            ("local.s", ".local huge\nhuge = 0x200000000\n.text\nnop\n"),
            ("native.s", ".globl far\nfar = 0x100000\n"),
            ("absolute.ld", "far = 0x200000000;\n"),
            ("expression.ld", "half = 0x100000000; far = half * 2;\n"),
            ("relative.ld", "SECTIONS { .extra : { far = . + 0x200000000; } } INSERT AFTER .text;\n"),
            ("high.ld", source["HIGH"]), ("low.ld", "far = 0x100000;\n"),
        ]:
            (root / name).write_text(text)
        for name in ["start", "local", "native"]:
            run(["aarch64-linux-gnu-as", name + ".s", "-o", name + ".o"])
        cases = [("numeric", ["--defsym=far=0x200000000"]), ("absolute", ["absolute.ld"]),
                 ("expression", ["expression.ld"]), ("relative", ["-T", "relative.ld"]),
                 ("high-script", ["-T", "high.ld", "low.ld"]),
                 ("high-native", ["-T", "high.ld", "native.o"])]
        for name, extra in cases:
            for local in [True, False]:
                for label, linker in [("GNU", args.gnu), ("LLD23", args.lld)]:
                    output = f"{name}-{local}-{label}.out"
                    objects = ["start.o", "local.o"] if local else ["start.o"]
                    run([linker, "-static", "-e", "_start", *objects, *extra, "-o", output])
                    run(["qemu-aarch64", str(root / output)])
    print(json.dumps({"fixtures": 12, "references": 2, "checked_runtime_outputs": 24,
                      "commands": logs}, indent=2))


if __name__ == "__main__":
    main()
