#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fail when a first-party crate has more than 1,000 lines of src/**/*.rs."""

from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    crates = sorted((root / "crates").glob("*/Cargo.toml")) + [root / "fuzz/Cargo.toml"]
    oversized = []
    for manifest in crates:
        lines = sum(
            len(source.read_bytes().splitlines())
            for source in (manifest.parent / "src").rglob("*.rs")
        )
        if lines > 1_000:
            oversized.append((manifest.parent.relative_to(root), lines))
    for crate, lines in oversized:
        print(f"{crate}: {lines:,} source lines (limit: 1,000)")
    if oversized:
        return 1
    print(f"crate-size: OK ({len(crates)} first-party crates)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
