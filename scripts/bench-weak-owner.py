#!/usr/bin/env python3
"""Prepare deterministic COFF fixtures and launch the private owner-facts bench.

--prepare DIR writes fixtures plus an executable named owner_facts. Put the
matching release unit-test executable beside it as owner_facts_test. The launcher
uses libtest only for access; the Rust adapter times just Owner::parse + encode.
"""
import argparse
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")


def fixture(sections, aliases, source, names):
    headers = bytearray(sections * 40)
    for i in range(sections):
        name = f".s{i:05}" if names == "unique" else (".data" if i % 3 else ".rdata")
        headers[i * 40:i * 40 + len(name)] = name.encode()
        struct.pack_into("<II", headers, i * 40 + 16, 64, 20 + sections * 40 + i * 64)
        struct.pack_into("<I", headers, i * 40 + 36, 0xC0300040)
    symbols = bytearray()
    for i in range(aliases):
        absolute = source == "absolute" or source == "mixed" and i % 2 == 0
        section = -1 if absolute else 1 + i * 17 % sections
        target = f"t{i:06}".encode().ljust(8, b"\0")
        weak = f"w{i:06}".encode().ljust(8, b"\0")
        symbols.extend(struct.pack("<8sIhHBB", target, i % 64, section, 0, 3, 0))
        symbols.extend(struct.pack("<8sIhHBB", weak, 0, 0, 0, 105, 1))
        symbols.extend(struct.pack("<II10x", i * 3, 3))
    header = struct.pack("<HHIIIHH", 0x8664, sections, 0, 20 + len(headers) + sections * 64, aliases * 3, 0, 0)
    payload = b"".join(bytes([i % 251]) * 64 for i in range(sections))
    return header + headers + payload + symbols + struct.pack("<I", 4)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", type=Path)
    parser.add_argument("case", nargs="?")
    parser.add_argument("iterations", nargs="?", type=int)
    args = parser.parse_args()
    if args.prepare:
        args.prepare.mkdir(parents=True, exist_ok=True)
        for sections in (1, 64, 1024):
            for aliases in (0, 1, 16, 128):
                for source in ("local", "absolute", "mixed"):
                    for names in ("unique", "repeat"):
                        case = f"{sections}-{aliases}-{source}-{names}"
                        (args.prepare / f"{case}.obj").write_bytes(fixture(sections, aliases, source, names))
        launcher = args.prepare / "owner_facts"
        launcher.write_bytes(Path(__file__).read_bytes())
        launcher.chmod(0o755)
        return
    root = Path(__file__).resolve().parent
    env = dict(os.environ, BALD_COMPONENT_INPUT=str(root / f"{args.case}.obj"),
               BALD_COMPONENT_CASE=args.case, BALD_COMPONENT_ITERATIONS=str(args.iterations))
    result = subprocess.run(["owner_facts_test", "--exact", "facts::bench_owner_facts", "--ignored",
                             "--nocapture", "--test-threads=1"], executable=str(root / "owner_facts_test"),
                            env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit(result.returncode)
    records = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"case"')]
    if len(records) != 1:
        raise RuntimeError(f"expected one benchmark record: {result.stdout}")
    print(json.dumps(records[0]))


if __name__ == "__main__":
    main()
