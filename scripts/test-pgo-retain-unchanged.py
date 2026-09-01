#!/usr/bin/env -S uv run --managed-python --python 3.13 --script

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("pgo_retain_unchanged.py")
SPEC = importlib.util.spec_from_file_location("pgo_retain_unchanged", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def profile(records: list[tuple[str, int, int]]) -> str:
    body = []
    for name, function_hash, count in records:
        body.append(
            f"{name}\n"
            "# Func Hash:\n"
            f"{function_hash}\n"
            "# Num Counters:\n"
            "1\n"
            "# Counter Values:\n"
            f"{count}"
        )
    return "# IR level Instrumentation Flag\n:ir\n" + "\n\n".join(body) + "\n"


class RetainUnchangedTest(unittest.TestCase):
    def test_retains_only_matching_symbols_and_function_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            prior = temporary / "prior.txt"
            fresh = temporary / "fresh.txt"
            output = temporary / "output.txt"
            prior.write_text(
                profile(
                    [
                        ("_RINvCsOLD_4same", 11, 101),
                        ("_RINvCsOLD_7changed", 12, 102),
                        ("crate.0123456789abcdef-cgu.0;legacy", 13, 103),
                    ]
                )
            )
            fresh.write_text(
                profile(
                    [
                        ("_RINvCsNEW_4same", 11, 201),
                        ("_RINvCsNEW_7changed", 99, 202),
                        ("crate.fedcba9876543210-cgu.0;legacy", 13, 203),
                        ("_RINvCsNEW_3new", 14, 204),
                    ]
                )
            )

            retained, new = MODULE.retain_unchanged_records(prior, fresh, output)

            self.assertEqual((retained, new), (2, 2))
            text = output.read_text()
            self.assertIn("_RINvCsNEW_4same\n# Func Hash:\n11", text)
            self.assertIn("# Func Hash:\n11\n# Num Counters:\n1\n# Counter Values:\n101", text)
            self.assertIn("# Func Hash:\n99\n# Num Counters:\n1\n# Counter Values:\n202", text)
            self.assertIn("crate.fedcba9876543210-cgu.0;legacy", text)
            self.assertIn("# Func Hash:\n13\n# Num Counters:\n1\n# Counter Values:\n103", text)

    def test_ambiguous_normalized_symbol_stays_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            prior = temporary / "prior.txt"
            fresh = temporary / "fresh.txt"
            output = temporary / "output.txt"
            prior.write_text(
                profile(
                    [
                        ("_RINvCsONE_4same", 11, 101),
                        ("_RINvCsTWO_4same", 11, 102),
                    ]
                )
            )
            fresh.write_text(profile([("_RINvCsNEW_4same", 11, 201)]))

            retained, new = MODULE.retain_unchanged_records(prior, fresh, output)

            self.assertEqual((retained, new), (0, 1))
            self.assertIn("# Counter Values:\n201", output.read_text())


if __name__ == "__main__":
    unittest.main()
