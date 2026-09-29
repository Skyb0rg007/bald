#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Carry valid counters for unchanged functions into a freshly trained profile.

Rust crate disambiguators change when an upstream package changes, so an
otherwise identical function can acquire a different profile symbol. LLVM's
function hash still describes its instrumented control-flow graph. Reuse a
prior record only when both the normalized Rust symbol and that hash match;
changed and ambiguous functions keep their freshly trained records.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path


RUST_V0_CRATE_HASH = re.compile(r"Cs[0-9A-Za-z]+_")
LEGACY_CGU_HASH = re.compile(r"([A-Za-z0-9_]+)\.[0-9a-f]{16}-cgu\.([0-9]+);")


def normalized_symbol(name: str) -> str:
    name = RUST_V0_CRATE_HASH.sub("CsHASH_", name)
    return LEGACY_CGU_HASH.sub(r"\1.HASH-cgu.\2;", name)


def read_text_profile(path: Path) -> tuple[str, list[tuple[tuple[str, str], str]]]:
    lines = path.read_text().strip().splitlines()
    if len(lines) < 3 or lines[:2] != ["# IR level Instrumentation Flag", ":ir"]:
        raise ValueError(f"{path}: unsupported instrumentation-profile text")

    records = []
    for record in "\n".join(lines[2:]).split("\n\n"):
        fields = record.splitlines()
        if len(fields) < 3 or fields[1] != "# Func Hash:":
            raise ValueError(f"{path}: malformed function record")
        records.append(((fields[0], fields[2]), record))
    return "\n".join(lines[:2]), records


def retain_unchanged_records(prior_text: Path, fresh_text: Path, output: Path) -> tuple[int, int]:
    prior_header, prior_records = read_text_profile(prior_text)
    fresh_header, fresh_records = read_text_profile(fresh_text)
    if prior_header != fresh_header:
        raise ValueError("instrumentation-profile headers differ")

    exact = dict(prior_records)
    normalized: dict[tuple[str, str], list[str]] = defaultdict(list)
    for (name, function_hash), record in prior_records:
        normalized[(normalized_symbol(name), function_hash)].append(record)

    retained = 0
    output_records = []
    for (name, function_hash), fresh_record in fresh_records:
        record = exact.get((name, function_hash))
        if record is None:
            candidates = normalized[(normalized_symbol(name), function_hash)]
            if len(candidates) == 1:
                fields = candidates[0].splitlines()
                fields[0] = name
                record = "\n".join(fields)
        if record is None:
            record = fresh_record
        else:
            retained += 1
        output_records.append(record)

    output.write_text(fresh_header + "\n" + "\n\n".join(output_records) + "\n")
    return retained, len(output_records) - retained


def llvm_profdata() -> Path:
    sysroot = subprocess.run(
        ("rustc", "--print", "sysroot"),
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout.strip()
    host = next(
        line.removeprefix("host: ")
        for line in subprocess.run(
            ("rustc", "-vV"),
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.splitlines()
        if line.startswith("host: ")
    )
    tool = Path(sysroot) / "lib" / "rustlib" / host / "bin" / "llvm-profdata"
    if not tool.is_file():
        raise FileNotFoundError(f"no llvm-profdata at {tool}")
    return tool


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior", type=Path)
    parser.add_argument("fresh", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    tool = llvm_profdata()
    with tempfile.TemporaryDirectory(prefix="bald-pgo-retain-") as temporary:
        temporary = Path(temporary)
        prior_text = temporary / "prior.txt"
        fresh_text = temporary / "fresh.txt"
        retained_text = temporary / "retained.txt"
        subprocess.run((tool, "merge", "--text", args.prior, "-o", prior_text), check=True)
        subprocess.run((tool, "merge", "--text", args.fresh, "-o", fresh_text), check=True)
        retained, fresh = retain_unchanged_records(prior_text, fresh_text, retained_text)
        subprocess.run((tool, "merge", "--sparse", retained_text, "-o", args.output), check=True)

    print(f"retained {retained} unchanged function records; kept {fresh} fresh records")


if __name__ == "__main__":
    main()
