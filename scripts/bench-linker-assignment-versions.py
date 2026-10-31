#!/usr/bin/env python3
"""Matched unchanged-output instruction controls for F1747–F1753.

Uses the production release profile and the existing Callgrind harness.
"""

from pathlib import Path
import runpy


def assignment_controls(root, run, cases):
    cases["fresh-alias-gnu"] = ["m0.o", "--defsym=alias=func0"]
    cases["fresh-alias-lld"] = ["-flavor", "gnu", "m0.o", "--defsym=alias=func0"]
    script = root / "assignment.ld"
    script.write_text("alias = func0;")
    cases["script-assignment-gnu"] = ["m0.o", str(script)]


if __name__ == "__main__":
    runpy.run_path(
        str(Path(__file__).with_name("bench-correctness-round7-fourth10.py"))
    )["main"](assignment_controls)
