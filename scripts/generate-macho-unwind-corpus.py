#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build one arm64 Mach-O object with many compact-unwind records.

The resulting workload.json can be added to a bench-replicas.py plan. Link
without dead stripping so every function participates in unwind discovery.
"""

import argparse
import json
from pathlib import Path
import subprocess


def source(functions: int) -> str:
    definitions = "\n".join(
        f"__attribute__((noinline)) int function_{i}(int x) {{ return x + {i}; }}"
        for i in range(functions)
    )
    last = functions - 1
    return definitions + f"\nint main(void) {{ return function_{last}(42-{last}); }}\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for sources, object, and workload.json")
    parser.add_argument("--functions", type=int, default=12000)
    args = parser.parse_args()
    if args.functions < 1:
        parser.error("--functions must be positive")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    c_file, object_file = output / "many.c", output / "many.o"
    c_file.write_text(source(args.functions))
    subprocess.run(
        ["xcrun", "clang", "-O0", "-target", "arm64-apple-macos11", "-c",
         str(c_file), "-o", str(object_file)],
        check=True,
    )
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    row = dict(
        name=f"unwind-{args.functions}", cwd=str(output),
        args=[str(object_file), "-lSystem", "-L", sdk + "/usr/lib", "--no-fork"],
        expected=42, rounds=48,
    )
    workload = output / "workload.json"
    workload.write_text(json.dumps(row, indent=2) + "\n")
    print(workload)


if __name__ == "__main__":
    main()
