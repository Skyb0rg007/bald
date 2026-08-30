#!/usr/bin/env python3
"""Fingerprint every input that can change Bald's release machine code."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
from pathlib import Path


SCHEMA = b"bald.pgo-source-key.v1\0"
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml")


def command_identity(command: str, *args: str) -> bytes:
    completed = subprocess.run(
        (command, *args),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return completed.stdout


def release_inputs(root: Path) -> list[Path]:
    inputs = [root / name for name in ROOT_FILES]
    cargo_config = root / ".cargo" / "config.toml"
    if cargo_config.is_file():
        inputs.append(cargo_config)

    for package in sorted((root / "crates").iterdir()):
        if not package.is_dir():
            continue
        inputs.append(package / "Cargo.toml")
        build_script = package / "build.rs"
        if build_script.is_file():
            inputs.append(build_script)
        source = package / "src"
        if source.is_dir():
            inputs.extend(sorted(source.rglob("*.rs")))

    rayon = root / "third-party" / "rayon-core"
    inputs.extend((rayon / "Cargo.toml", rayon / "Cargo.lock", rayon / "build.rs"))
    inputs.extend(sorted((rayon / "src").rglob("*.rs")))
    return [path for path in inputs if path.is_file()]


def source_key(root: Path, rustc_identity: bytes, cargo_identity: bytes) -> str:
    root = root.resolve()
    digest = hashlib.sha256()
    digest.update(SCHEMA)
    digest.update(b"rustc\0" + rustc_identity + b"\0")
    digest.update(b"cargo\0" + cargo_identity + b"\0")
    for path in release_inputs(root):
        relative = path.resolve().relative_to(root)
        digest.update(relative.as_posix().encode() + b"\0")
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1 << 20), b""):
                digest.update(block)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="workspace root (defaults to the script's workspace)",
    )
    parser.add_argument("--check", type=Path, help="fail unless this file contains the key")
    args = parser.parse_args()

    key = source_key(
        args.root,
        command_identity("rustc", "-vV"),
        command_identity("cargo", "-Vv"),
    )
    if args.check is None:
        print(key)
        return

    try:
        trained = args.check.read_text().strip()
    except OSError as error:
        parser.exit(1, f"PGO source key cannot be read: {error}\n")
    if trained != key:
        parser.exit(
            1,
            "PGO profile is stale for this source/toolchain\n"
            f"  trained: {trained or '<empty>'}\n"
            f"  current: {key}\n",
        )


if __name__ == "__main__":
    main()
