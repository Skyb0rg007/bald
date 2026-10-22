#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay semantic companions against an existing difftest-gold-testsuite WORK."""
import argparse
from pathlib import Path
import sys

from gold_semantics import run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--bald", required=True, type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--expect", type=Path)
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--case", action="append", help="run only this companion (repeatable)")
    args = parser.parse_args()
    if args.update and (not args.expect or args.case):
        parser.error("--update requires --expect and the full companion suite")
    work = args.work.resolve()
    reference = (args.reference or work / "build/gold/ld-new.reference").resolve()
    return run(work, args.source.resolve(), args.bald.resolve(), reference, args.expect, args.update, args.case)


if __name__ == "__main__":
    sys.exit(main())
