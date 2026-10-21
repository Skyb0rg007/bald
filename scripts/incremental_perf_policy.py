#!/usr/bin/env python3
"""Classify incremental performance measurements without changing their data.

Input: {"rows": [{"mode": "cold-cache", "ratio": 1.02,
                 "coverage": "newly patchable case", ...}]}
Extra fields (absolute costs, source/binary IDs, evidence) are retained.
Exit 0: strict checks pass; 1: regression held; 2: cold setup review needed.
A review is never an automatic acceptance or a replacement for profiling.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

STRICT_LIMIT = 1.015
MODES = ("no-cache", "cold-cache", "null", "edited", "declined")


def assess(row: dict) -> dict:
    """Only new coverage with incremental enabled can receive cold review."""
    mode = row["mode"]
    ratio = row["ratio"]  # Candidate / baseline; larger means slower.
    if mode not in MODES:
        raise ValueError(f"unknown incremental performance mode: {mode!r}")
    if (isinstance(ratio, bool) or not isinstance(ratio, (float, int))
            or not math.isfinite(ratio) or ratio <= 0):
        raise ValueError("ratio must be a finite positive candidate/baseline number")
    coverage = row.get("coverage", "")
    if not isinstance(coverage, str):
        raise ValueError("coverage must describe the newly supported incremental case")
    if ratio <= STRICT_LIMIT:
        decision = "pass"
    elif mode == "cold-cache" and coverage.strip():
        decision = "review_cold_setup_cost"
    else:
        decision = "hold_regression"
    return {**row, "policy_strict_limit": STRICT_LIMIT, "policy_decision": decision}


def review(report: dict) -> dict:
    rows = report["rows"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("a nonempty measurement row list is required")
    assessed = [assess(row) for row in rows]
    decisions = {row["policy_decision"] for row in assessed}
    status = ("hold_regression" if "hold_regression" in decisions else
              "review_cold_setup_cost" if "review_cold_setup_cost" in decisions
              else "pass")
    return {**report, "rows": assessed, "policy_decision": status}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    result = review(json.loads(args.report.read_text()))
    print(json.dumps(result, indent=2, allow_nan=False))
    return {"pass": 0, "hold_regression": 1, "review_cold_setup_cost": 2}[result["policy_decision"]]


if __name__ == "__main__":
    raise SystemExit(main())
