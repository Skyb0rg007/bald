#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Reject oversized files before they accidentally enter Git."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

from git_artifact_policy import violation_reason


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit-mib", type=float, default=10.0)
    args = parser.parse_args()
    limit = int(args.limit_mib * 1024 * 1024)
    if limit <= 0:
        parser.error("--limit-mib must be positive")

    repository = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    listed = subprocess.run(
        ["git", "-C", str(repository), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    oversized = []
    artifacts = []
    for raw in listed.split(b"\0"):
        if not raw:
            continue
        relative = raw.decode(errors="surrogateescape")
        path = repository / relative
        if path.exists() or path.is_symlink():
            size = path.lstat().st_size
            if size > limit:
                oversized.append((size, relative))
            if reason := violation_reason(relative, size):
                artifacts.append((relative, reason))

    if oversized:
        print(f"files larger than the {args.limit_mib:g} MiB Git limit:")
        for size, path in sorted(oversized, reverse=True):
            print(f"  {size / (1024 * 1024):8.2f} MiB  {path}")
        print("store bulk corpora/results externally and track a manifest plus checksum")
    if artifacts:
        print("audit artifact policy violations:")
        for path, reason in artifacts:
            print(f"  {path}: {reason}")
    if oversized or artifacts:
        return 1
    print(f"git-size: OK (file limit {args.limit_mib:g} MiB; audit artifact policy satisfied)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
