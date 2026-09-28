"""Small shared primitives used by repository maintenance scripts."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shlex
from pathlib import Path
from types import ModuleType


def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def expand_response_files(arguments):
    """Yield arguments with each ``@file`` replaced by its shell-split contents, recursively."""
    for argument in arguments:
        if argument.startswith("@"):
            yield from expand_response_files(shlex.split(Path(argument[1:]).read_text()))
        else:
            yield argument


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_script(filename: str, name: str | None = None) -> ModuleType:
    """Import a sibling script whose hyphenated filename is not a module name."""
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name or path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def save_json(path: Path, value: object) -> None:
    """Write indented JSON through a temporary sibling and an atomic rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
