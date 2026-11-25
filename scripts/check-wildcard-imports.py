#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Ban wildcard imports where clippy cannot.

`clippy::wildcard_imports` skips integration tests, function-local imports
and `use super::*`. This allows `prelude::*`, and `use super::*` in test
code (a `#[cfg(test)]` module, a `tests.rs` file or a `tests/` directory),
and nothing else, in every first-party Rust file.
"""

import re
from pathlib import Path

COMMENT = re.compile(r"//[^\n]*")
USE = re.compile(r"(?<![\w.'\"])use\s+(?:::)?[A-Za-z_{][^;]*;")
STAR = re.compile(r"([\w:]*)::\s*\*")
MOD = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")


def test_file(source: Path) -> bool:
    return "tests" in source.parts or source.name == "tests.rs" or source.stem.endswith("_tests")


def in_test_module(lines: list[str], line: int) -> bool:
    """Whether the `use` on `line` sits in an inline `#[cfg(...test...)]` module."""
    indent = len(lines[line]) - len(lines[line].lstrip())
    for index in range(line - 1, -1, -1):
        found = MOD.match(lines[index])
        if found and len(found.group(1)) < indent:
            attributes = lines[max(0, index - 3) : index]
            return any(re.search(r"cfg\([^)]*\btest\b", text) for text in attributes)
    return False


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    found = []
    for directory in ("crates", "fuzz"):
        for source in sorted((root / directory).rglob("*.rs")):
            if "target" in source.relative_to(root).parts:
                continue
            text = COMMENT.sub(lambda comment: " " * len(comment.group(0)), source.read_text("utf-8"))
            lines = text.split("\n")
            for statement in USE.finditer(text):
                for star in STAR.finditer(statement.group(0)):
                    line = text.count("\n", 0, statement.start() + star.start())
                    prefix = star.group(1)
                    if prefix.endswith("prelude"):
                        continue
                    whole_super = re.fullmatch(r"use\s+super::\*\s*;", statement.group(0))
                    if whole_super and (test_file(source) or in_test_module(lines, line)):
                        continue
                    found.append(f"{source.relative_to(root)}:{line + 1}: {star.group(0)}")
    for entry in found:
        print(entry)
    if found:
        print("wildcard-imports: name each item; only prelude::* and test use super::* are allowed")
        return 1
    print("wildcard-imports: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
