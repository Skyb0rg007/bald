#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fingerprint every input that can change Bald's release machine code."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
from pathlib import Path


SCHEMA = b"bald.pgo-source-key\0"
TOOLCHAIN_SCHEMA = b"bald.pgo-toolchain-key\0"
ROOT_FILES = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    # These scripts define release code-generation and link flags. Omitting
    # them lets a materially different executable masquerade as profile-exact.
    "scripts/build-pgo.sh",
    "scripts/pgo-profile-paths.sh",
    "scripts/pgo-storage.py",
    "scripts/pgo-train.sh",
    # The training corpus decides which code paths get counters at all; a
    # profile trained on a different corpus is not the committed one.
    "scripts/pgo-corpus.sh",
)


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

    for name in ("rayon", "rayon-core"):
        rayon = root / "third-party" / name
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


def toolchain_key(rustc_identity: bytes, cargo_identity: bytes) -> str:
    digest = hashlib.sha256()
    digest.update(TOOLCHAIN_SCHEMA)
    digest.update(b"rustc\0" + rustc_identity + b"\0")
    digest.update(b"cargo\0" + cargo_identity + b"\0")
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
    parser.add_argument(
        "--toolchain",
        action="store_true",
        help="print only the compiler/tooling identity used by the profile",
    )
    args = parser.parse_args()

    rustc_identity = command_identity("rustc", "-vV")
    cargo_identity = command_identity("cargo", "-Vv")
    if args.toolchain:
        if args.check is not None:
            parser.error("--toolchain and --check cannot be used together")
        print(toolchain_key(rustc_identity, cargo_identity))
        return

    key = source_key(args.root, rustc_identity, cargo_identity)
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
