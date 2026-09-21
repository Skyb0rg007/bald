#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Verify and extract the pinned large-C++ corpus outside the repository."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request

from large_cpp_corpus import (
    ARCHIVE_BYTES,
    ARCHIVE_MD5,
    ARCHIVE_URL,
    SUITES,
    save_inventory,
    verify_inventory,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument(
        "--download", action="store_true", help="download if archive is absent"
    )
    parser.add_argument("--suite", choices=SUITES, default="mold-readme")
    args = parser.parse_args()
    if not args.archive.exists() and args.download:
        args.archive.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.archive.with_suffix(".download")
        urllib.request.urlretrieve(ARCHIVE_URL, temporary)
        temporary.rename(args.archive)
    with args.archive.open("rb") as source:
        digest = hashlib.file_digest(source, "md5").hexdigest()
    if digest != ARCHIVE_MD5 or args.archive.stat().st_size != ARCHIVE_BYTES:
        raise RuntimeError("archive size/checksum does not match pinned Zenodo input")
    if args.destination.exists() and any(args.destination.iterdir()):
        raise RuntimeError(
            "destination must be empty to prevent mixing corpus versions"
        )
    args.destination.mkdir(parents=True, exist_ok=True)
    print(f"Archive verified; extracting {len(SUITES[args.suite])} workloads", flush=True)
    with tarfile.open(args.archive, "r|gz") as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if len(parts) > 1 and parts[0] == "bench" and parts[1] in SUITES[args.suite]:
                archive.extract(member, args.destination, filter="data")
    manifest = save_inventory(args.destination / "bench", args.suite)
    verify_inventory(args.destination / "bench", args.suite)
    print(f"Prepared {len(manifest['files'])} content-addressed files", flush=True)


if __name__ == "__main__":
    main()
