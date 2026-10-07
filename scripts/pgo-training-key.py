#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Content key for an external linker's source-matched PGO training inputs."""

from __future__ import annotations

import argparse
import hashlib
import re
import shlex
from pathlib import Path

import bench_manifest


def update_file(digest, path: Path, seen: set[Path]) -> None:
    path = path.resolve()
    if path in seen or not path.is_file():
        return
    seen.add(path)
    digest.update(str(path).encode() + b"\0")
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)


def update_script(digest, label: str, path: Path) -> None:
    """Hash a checkout's script by content alone: the same recipe run from
    another checkout must not retrain (and so change) the rival binary."""
    digest.update(label.encode() + b"\0" + path.read_bytes() + b"\0")


def update_linker_script(
    digest, path: Path, search_directories: list[Path], seen: set[Path]
) -> None:
    """Hash files named by a GNU ld INPUT/GROUP script, if ``path`` is one."""
    try:
        text = path.read_text(errors="strict")
    except (OSError, UnicodeDecodeError):
        return
    if not re.search(r"\b(?:INPUT|GROUP)\s*\(", text):
        return
    words = re.findall(r"-l[^\s()]+|/[^\s()]+|[A-Za-z0-9_+./-]+", text)
    for word in words:
        if word in {"INPUT", "GROUP", "AS_NEEDED", "OUTPUT_FORMAT"}:
            continue
        candidates: list[Path]
        if word.startswith("-l"):
            name = word[2:]
            candidates = [
                directory / filename
                for directory in search_directories
                for filename in (f"lib{name}.so", f"lib{name}.a")
            ]
        else:
            candidate = Path(word)
            candidates = (
                [candidate]
                if candidate.is_absolute()
                else [path.parent / candidate]
                + [directory / candidate for directory in search_directories]
            )
        selected = next((candidate for candidate in candidates if candidate.is_file()), None)
        if selected is not None:
            update_file(digest, selected, seen)


def update_response(digest, response: Path, cwd: Path, seen: set[Path]) -> None:
    update_file(digest, response, seen)
    tokens = shlex.split(response.read_text(errors="replace"))
    search_directories: list[Path] = []
    static = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.startswith("@"):
            nested = Path(token[1:])
            if not nested.is_absolute():
                nested = cwd / nested
            if nested.is_file():
                update_response(digest, nested, cwd, seen)
            index += 1
            continue
        if token in ("-Bstatic", "-dn", "-static"):
            static = True
        elif token in ("-Bdynamic", "-dy", "-call_shared"):
            static = False
        directory_text = None
        if token == "-L" and index + 1 < len(tokens):
            index += 1
            directory_text = tokens[index]
        elif token.startswith("-L") and len(token) > 2:
            directory_text = token[2:]
        elif token == "--library-path" and index + 1 < len(tokens):
            index += 1
            directory_text = tokens[index]
        elif token.startswith("--library-path="):
            directory_text = token.partition("=")[2]
        if directory_text is not None:
            directory = Path(directory_text)
            if not directory.is_absolute():
                directory = cwd / directory
            directory = directory.resolve()
            search_directories.append(directory)
            # Search order depends on names in every preceding directory.  A
            # new earlier candidate must invalidate the key even though the old
            # selected library's bytes did not change.
            if directory.is_dir():
                digest.update(str(directory).encode() + b"\0")
                for entry in sorted(directory.iterdir(), key=lambda path: path.name):
                    digest.update(entry.name.encode(errors="surrogateescape") + b"\0")
            index += 1
            continue
        library = None
        if token == "-l" and index + 1 < len(tokens):
            index += 1
            library = tokens[index]
        elif token.startswith("-l") and len(token) > 2:
            library = token[2:]
        elif token == "--library" and index + 1 < len(tokens):
            index += 1
            library = tokens[index]
        elif token.startswith("--library="):
            library = token.partition("=")[2]
        if library is not None:
            names = (
                [library[1:]]
                if library.startswith(":")
                else ([f"lib{library}.a"] if static
                      else [f"lib{library}.so", f"lib{library}.a"])
            )
            selected = next(
                (directory / name for directory in search_directories for name in names
                 if (directory / name).is_file()),
                None,
            )
            if selected is not None:
                update_file(digest, selected, seen)
                update_linker_script(digest, selected, search_directories, seen)
            else:
                # Missing resolution must be explicit rather than silently
                # collapsing to the same key as a command with no -l option.
                digest.update(f"unresolved-library:{library}".encode() + b"\0")
            index += 1
            continue
        candidate = Path(token)
        if not candidate.is_absolute():
            candidate = cwd / candidate
        update_file(digest, candidate, seen)
        index += 1


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--linker-name", choices=("wild", "reld", "mold"), required=True)
    parser.add_argument("--linker-repo", type=Path, required=True)
    parser.add_argument("--linker-pgo-root", type=Path, required=True)
    parser.add_argument("--bench", type=Path, required=True)
    parser.add_argument("--mold-build", type=Path, required=True)
    parser.add_argument("--w10-rsp", type=Path, required=True)
    parser.add_argument("--musl-root", type=Path, required=True)
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--compiler-version", required=True)
    args = parser.parse_args()

    digest = hashlib.sha256()
    seen: set[Path] = set()
    digest.update(b"bald.external-linker-pgo-training-key\0")
    digest.update(args.linker_name.encode() + b"\0")
    digest.update(args.compiler_version.encode() + b"\0")
    update_script(digest, "key", Path(__file__))
    update_script(digest, "manifest", Path(bench_manifest.__file__))
    update_script(digest, "recipe", args.recipe)

    digest.update(bench_manifest.source_tree_fingerprint(
        args.linker_repo, excluded_roots=(args.linker_pgo_root,)
    ).encode() + b"\0")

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
