#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise the real pinned scanner's detection, scope and repeatability."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from script_support import load_script


RUST = """fn summarize(values: &[u32], seed: u32) -> u32 {
    let mut total = seed;
    let mut previous = seed.rotate_left(3);
    for value in values {
        let next = value.wrapping_add(previous);
        if next > total {
            total = total.wrapping_add(next);
        } else {
            total = total.wrapping_sub(next);
        }
        previous = next.rotate_right(7);
        total ^= previous;
    }
    if total == seed {
        total = total.wrapping_add(19);
    }
    total.rotate_left(11)
}
"""
PYTHON = """def summarize(values, seed):
    total = seed
    previous = seed * 3
    for value in values:
        next_value = value + previous
        if next_value > total:
            total += next_value
        else:
            total -= next_value
        previous = next_value * 7
        total ^= previous
    if total == seed:
        total += 19
    for value in reversed(values):
        previous = total + value
        if previous > seed:
            total ^= previous
        elif previous == seed:
            total += previous
        else:
            total -= previous
    return total * 11
"""


class DuplicateTests(unittest.TestCase):
    def test_detector_and_repeatability(self):
        checker = load_script("check-duplicates.py", "check_duplicates_under_test")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = {
                "crates/example/src/original.rs": RUST,
                "crates/example/src/copied.rs": RUST.replace("    ", "  ").replace(
                    "let next", "// Formatting and comments do not hide copies.\n        let next"),
                "crates/example/src/renamed.rs": RUST.replace("total", "result").replace(
                    "previous", "prior").replace("19", "23"),
                "crates/example/src/structural.rs": RUST.replace(
                    "total ^= previous;", "total ^= previous;\n        total += seed;"
                ),
                "scripts/original.py": PYTHON,
                "scripts/copied.py": PYTHON.replace("    ", "  "),
                "scripts/renamed.py": PYTHON.replace("total", "result").replace("19", "23"),
                "scripts/fixtures/excluded.py": PYTHON,
                "scripts/results/excluded.py": PYTHON,
                "crates/example/target/excluded.rs": RUST,
                "third-party/vendor/src/excluded.rs": RUST,
                "fuzz/fuzz_targets/unique.rs": "fn main() {}\n",
            }
            for name, source in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            output = root / "reports"
            with contextlib.redirect_stdout(io.StringIO()):
                exact = checker.scan(root, output / "exact", "exact")
                near = checker.scan(root, output / "near", "near")
                checker.scan(root, output / "repeat", "near")
            self.assertEqual(
                (output / "near/findings.json").read_bytes(),
                (output / "repeat/findings.json").read_bytes(),
            )
            exact_files = {file["path"] for finding in exact["findings"] for file in finding["files"]}
            self.assertIn("crates/example/src/copied.rs", exact_files)
            self.assertIn("scripts/copied.py", exact_files)
            near_files = {file["path"] for finding in near["findings"] for file in finding["files"]}
            self.assertFalse(any("excluded" in name for name in exact_files | near_files))
            renamed = {file["path"] for finding in near["findings"]
                       if finding["kind"] == "renamed" for file in finding["files"]}
            self.assertIn("crates/example/src/renamed.rs", renamed)
            self.assertIn("scripts/renamed.py", renamed)
            structural = {file["path"] for finding in near["findings"]
                          if finding.get("method") == "ast" for file in finding["files"]}
            self.assertIn("crates/example/src/structural.rs", structural)
            stable = json.loads((output / "near/findings.json").read_text())
            self.assertNotIn(str(root), json.dumps(stable))
            self.assertNotIn("detectionDate", json.dumps(stable))


if __name__ == "__main__":
    unittest.main()
