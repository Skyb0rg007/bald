#!/usr/bin/env python3
"""Content key for Wild's source-matched PGO training inputs."""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
from pathlib import Path


def update_file(digest, path: Path, seen: set[Path]) -> None:
    path = path.resolve()
    if path in seen or not path.is_file():
        return
    seen.add(path)
    digest.update(str(path).encode() + b"\0")
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)


def update_response(digest, response: Path, cwd: Path, seen: set[Path]) -> None:
    update_file(digest, response, seen)
    for token in shlex.split(response.read_text(errors="replace")):
        if token.startswith("@"):
            nested = Path(token[1:])
            if not nested.is_absolute():
                nested = cwd / nested
            if nested.is_file():
                update_response(digest, nested, cwd, seen)
            continue
        candidate = Path(token)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        update_file(digest, candidate, seen)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wild-repo", type=Path, required=True)
    parser.add_argument("--bench", type=Path, required=True)
    parser.add_argument("--mold-build", type=Path, required=True)
    parser.add_argument("--w10-rsp", type=Path, required=True)
    parser.add_argument("--musl-root", type=Path, required=True)
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--rustc-version", required=True)
    args = parser.parse_args()

    digest = hashlib.sha256()
    seen: set[Path] = set()
    digest.update(b"bald.wild-pgo-training-key.v1\0")
    digest.update(args.rustc_version.encode() + b"\0")
    update_file(digest, Path(__file__), seen)
    update_file(digest, args.recipe, seen)

    tracked = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=args.wild_repo,
        check=True,
        capture_output=True,
    ).stdout.split(b"\0")
    for relative in tracked:
        if relative:
            update_file(digest, args.wild_repo / relative.decode(), seen)

    for path in sorted((args.bench / "w1").glob("*.o")):
        update_file(digest, path, seen)
    for path in sorted((args.bench / "cpp-dbg").glob("*.o")):
        update_file(digest, path, seen)
    update_response(digest, args.bench / "mold-link.rsp", args.mold_build, seen)
    update_response(digest, args.bench / "mold-fs-link.rsp", args.mold_build, seen)
    update_response(digest, args.w10_rsp, args.bench, seen)
    for path in (
        args.musl_root / "crt1.o",
        args.musl_root / "libc.a",
        args.bench / "musl" / "main.o",
    ):
        update_file(digest, path, seen)
    print(digest.hexdigest())


if __name__ == "__main__":
    main()
