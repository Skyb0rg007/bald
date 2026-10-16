"""Preserve executable proxy names when selecting Wasm preparation tools."""
from pathlib import Path
import shutil


def executable(value):
    path = shutil.which(str(value))
    if path is None:
        raise ValueError(f'missing executable: {value}')
    return str(Path(path).absolute())
