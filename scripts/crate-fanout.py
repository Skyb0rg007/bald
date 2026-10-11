#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Report rebuild fan-out in the workspace crate graph.

A crate's fan-out is the number of workspace crates that depend on it,
directly or not: what `cargo build` recompiles after an edit to it. Normal
and build dependencies count; dev-dependencies do not.

    crate-fanout.py                     the 20 crates with the largest fan-out
    crate-fanout.py --top 50
    crate-fanout.py --crate bald-elf-m68k --crate bald-elf-types
    crate-fanout.py --dependents bald-elf-m68k   who rebuilds, by name
    crate-fanout.py --why bald-layout-types      direct deps and dependents
"""

import argparse
import json
import subprocess
from collections import defaultdict
from pathlib import Path


def graph(root: Path) -> tuple[set[str], dict[str, set[str]]]:
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=root
        )
    )
    names = {package["name"] for package in metadata["packages"]}
    dependents: dict[str, set[str]] = defaultdict(set)
    for package in metadata["packages"]:
        for dependency in package["dependencies"]:
            if dependency["name"] in names and dependency.get("kind") in (None, "build"):
                dependents[dependency["name"]].add(package["name"])
    return names, dependents


def closure(dependents: dict[str, set[str]], name: str) -> set[str]:
    seen: set[str] = set()
    stack = [name]
    while stack:
        for dependent in dependents[stack.pop()]:
            if dependent not in seen:
                seen.add(dependent)
                stack.append(dependent)
    return seen


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--crate", action="append", default=[])
    parser.add_argument("--dependents", metavar="CRATE")
    parser.add_argument("--why", metavar="CRATE")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    names, dependents = graph(root)
    sizes: dict[str, int] = {}

    def size(name: str) -> int:
        if name not in sizes:
            sizes[name] = len(closure(dependents, name))
        return sizes[name]

    if args.dependents:
        for name in sorted(closure(dependents, args.dependents)):
            print(name)
        return
    if args.why:
        dependencies = {d for d, users in dependents.items() if args.why in users}
        print(f"{size(args.why):5} {args.why}")
        for label, crates in (("depends on", dependencies), ("used by", dependents[args.why])):
            print(f"  {label}:")
            for name in sorted(crates, key=lambda n: (-size(n), n)):
                print(f"    {size(name):5} {name}")
        return
    rows = args.crate or sorted(names, key=lambda n: (-size(n), n))[: args.top]
    print(f"{len(names)} workspace crates")
    for name in rows:
        print(f"{size(name):5} {name}")


if __name__ == "__main__":
    main()
