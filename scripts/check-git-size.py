#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Reject oversized files before they accidentally enter Git."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit-mib", type=float, default=10.0)
    args = parser.parse_args()
    limit = int(args.limit_mib * 1024 * 1024)
    if limit <= 0:
        parser.error("--limit-mib must be positive")

    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    oversized = []
    for raw in listed.split(b"\0"):
        if not raw:
            continue
        path = Path(raw.decode(errors="surrogateescape"))
        if path.exists() or path.is_symlink():
            size = path.lstat().st_size
            if size > limit:
                oversized.append((size, path))

    if oversized:
        print(f"files larger than the {args.limit_mib:g} MiB Git limit:")
        for size, path in sorted(oversized, reverse=True):
            print(f"  {size / (1024 * 1024):8.2f} MiB  {path}")
        print("store bulk corpora/results externally and track a manifest plus checksum")
        return 1
    print(f"git-size: OK (no candidate exceeds {args.limit_mib:g} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
