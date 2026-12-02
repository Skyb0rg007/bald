#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Regenerate the bald binary's hot-function order for its final link.

A link touches a few MB of bald's 60 MB of code, scattered across it, and
every first touch of a 64 KiB stretch is a page fault: about 400 per small
link, a sixth of its time. scripts/link-ordered.sh, the workspace linker,
matches the committed list against the link's own symbols (ignoring crate
hashes, which dependency edits change) and passes them to LLD's
--symbol-ordering-file, which places these functions first and together, so
the same work faults a few dozen times. Regenerate when coverage decays.

The list holds the functions branch-record sampling sees run while the given
bald links the scorecard's trained workloads, then small C and C++ programs
through gcc and g++ (the dynamic links most builds make), in both
personalities, in the order they first run. The scorecard's held-out
workloads measure the result.

Usage: scripts/symbol-order.py [--bald target/release/bald] [--runs 5]
Needs perf with branch-stack sampling (AMD Zen 3+ BRS/LBRv2, or Intel LBR);
set PERF to choose the binary. The bald given must be position-dependent
(the release build is), so sampled addresses are symbol addresses.
"""

from __future__ import annotations

import argparse
import bisect
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "crates" / "bald" / "symbol-order" / "x86_64-unknown-linux-gnu.txt"
PROGRAMS = {
    "hello.c": "#include <stdio.h>\nint main(void) { puts(\"hello\"); return 0; }\n",
    "hello.cc": (
        "#include <iostream>\n#include <map>\n#include <string>\n#include <vector>\n"
        "int main(int argc, char **argv) {\n"
        "  std::map<std::string, std::vector<int>> m;\n"
        "  for (int i = 0; i < argc; i++) m[argv[i]].push_back(i);\n"
        "  for (auto &[k, v] : m) std::cout << k << v.size() << '\\n';\n"
        "  return 0;\n}\n"
    ),
}
ADDRESS = re.compile(r"0x([0-9a-f]+)/0x([0-9a-f]+)/")
IP = re.compile(r"^\s*([0-9a-f]+)\s")


def text_symbols(binary: Path) -> list[tuple[int, int, str]]:
    listing = subprocess.run(["nm", "--defined-only", "-S", str(binary)],
                             capture_output=True, text=True, check=True).stdout
    symbols = []
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[2] in "tTwW":
            symbols.append((int(fields[0], 16), max(int(fields[1], 16), 1), fields[3]))
    return sorted(symbols)


def position_dependent(binary: Path) -> bool:
    header = subprocess.run(["readelf", "-h", str(binary)], capture_output=True, text=True, check=True).stdout
    return re.search(r"Type:\s+EXEC", header) is not None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bald", type=Path, default=ROOT / "target" / "release" / "bald")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    bald = args.bald.resolve()
    if not position_dependent(bald):
        sys.exit(f"{bald}: not a position-dependent executable")
    spec = importlib.util.spec_from_file_location("scorecard", ROOT / "scripts" / "bench-scorecard.py")
    score = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = score
    spec.loader.exec_module(score)
    workloads = [workload for workload in score.workload_matrix() if workload.population == "trained"]
    perf = os.environ.get("PERF", "perf")
    symbols = text_symbols(bald)
    starts = [start for start, _, _ in symbols]
    first: dict[int, int] = {}

    def note(address: int) -> None:
        index = bisect.bisect_right(starts, address) - 1
        if index >= 0 and address < symbols[index][0] + symbols[index][1]:
            first.setdefault(index, len(first))

    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        data = scratch / "perf.data"
        output = scratch / "out"

        def sample(name: str, command: list[str], cwd: Path, comm: str) -> None:
            for personality in ("lld", "gnu"):
                environment = dict(os.environ, BALD_CACHE="0")
                driver = "ld.lld" if personality == "lld" else "ld.bfd"
                selected = ([command[0], "-flavor", driver, *command[1:]]
                            if command[0] == str(bald) else [*command, f"-fuse-ld={personality if personality == 'lld' else 'bfd'}"])
                for _ in range(args.runs):
                    subprocess.run([perf, "record", "-q", "-b", "-e", "cycles:u", "-c", "3000",
                                    "-o", str(data), "--", *selected],
                                   cwd=cwd, env=environment, check=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    script = subprocess.run([perf, "script", "-i", str(data), "--comm", comm,
                                             "-F", "ip,brstack"],
                                            capture_output=True, text=True, check=True).stdout
                    for line in script.splitlines():
                        if match := IP.match(line):
                            note(int(match[1], 16))
                        for source, target in ADDRESS.findall(line):
                            note(int(source, 16))
                            note(int(target, 16))
            print(f"{name}: {len(first)} functions", file=sys.stderr)

        for workload in workloads:
            command = score.command("bald", workload, output, None)
            command[0] = str(bald)
            sample(workload.name, command, workload.cwd, bald.name)
        # The compiler drivers find bald as `ld` in the -B directory.
        tools = scratch / "tools"
        tools.mkdir()
        for driver in ("ld.bfd", "ld.lld"):
            (tools / driver).symlink_to(bald)
        for source, driver in (("hello.c", "gcc"), ("hello.cc", "g++")):
            (scratch / source).write_text(PROGRAMS[source])
            subprocess.run([driver, "-O2", "-c", source], cwd=scratch, check=True)
            obj = Path(source).with_suffix(".o").name
            sample(f"{driver} {source}", [driver, "-B", str(tools), obj, "-o", str(output)], scratch, "ld")
    order = sorted(first, key=first.get)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("".join(symbols[index][2] + "\n" for index in order))
    size = sum(symbols[index][1] for index in order)
    print(f"{args.output}: {len(order)} functions, {size / 1e6:.1f} MB of code", file=sys.stderr)


if __name__ == "__main__":
    main()
