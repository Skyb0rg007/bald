#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Validate and pack per-link routing records into compressed JSON Lines."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import tempfile
from pathlib import Path

from script_support import sha256_file as sha256


from route_contract import validate as validate_route


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--remove-source",
        action="store_true",
        help="remove validated source records only after the pack is complete",
    )
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"refusing to overwrite existing output: {args.output}")
    paths = sorted(args.record_dir.glob("route-*.json"))
    if not paths:
        parser.error(f"no route-*.json records in {args.record_dir}")
    args.output.parent.mkdir(parents=True, exist_ok=True)

    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=args.output.parent,
            prefix=f".{args.output.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_name = Path(temporary.name)
        with gzip.open(temporary_name, "wt", encoding="utf-8", compresslevel=9) as packed:
            for path in paths:
                with path.open(encoding="utf-8") as source:
                    record = json.load(source)
                validate_route(record, path)
                json.dump(record, packed, separators=(",", ":"), sort_keys=True)
                packed.write("\n")
        # A pre-check alone has a race: os.replace would overwrite a file
        # created while compression was running. The temp and destination are
        # in one directory, so a hard link publishes atomically and fails if
        # the final name appeared in the meantime.
        os.link(temporary_name, args.output)
        temporary_name.unlink()
        temporary_name = None
    finally:
        if temporary_name is not None:
            temporary_name.unlink(missing_ok=True)

    digest = sha256(args.output)
    print(f"packed {len(paths)} records into {args.output}")
    print(f"bytes {args.output.stat().st_size}")
    print(f"sha256 {digest}")
    if args.remove_source:
        for path in paths:
            path.unlink()
        print(f"removed {len(paths)} source records")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"route-pack: {error}", file=sys.stderr)
        raise SystemExit(1)
