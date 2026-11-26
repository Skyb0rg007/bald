#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run the captured application corpus AND the required large-C++ matrix.

Neither group is optional. Reports stay separate by workload and LTO/output
contract; completion is recorded only after both runners finish.
"""

import argparse
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

ROOT = Path(__file__).resolve().parent


def captured_all_wins(rows):
    return bool(rows) and all(
        not row.get("errors")
        and row.get("paired_b_over_a_ci95", [0, 0])[0] > 1
        for row in rows
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--rival", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--large-cpp-inputs", type=Path, required=True)
    parser.add_argument(
        "--capture-root-list",
        type=Path,
        default=Path("/home/user/reference/bald-captured-apps/capture-roots.txt"),
    )
    parser.add_argument(
        "--invocations-from",
        type=Path,
        default=ROOT / "fixtures/ext4-mold-primary.json.gz",
    )
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--require-wins", action="store_true")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--large-cpp-suite", choices=["mold-readme", "article"],
                        default="mold-readme")
    parser.add_argument("--reference", type=Path, help="large-C++ export reference linker")
    args = parser.parse_args()
    destination = args.output_dir.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    report = {"complete": False, "all_wins": False, "groups": {}, "group_wins": {}}
    report_path = destination / "corpus.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    with tempfile.TemporaryDirectory(prefix="bald-corpus-", dir="/tmp") as temporary:
        work = Path(temporary)
        bald = work / "bald"
        bald.mkdir()
        (bald / "ld").symlink_to(args.bald.resolve())
        data = args.invocations_from.read_bytes()
        if args.invocations_from.suffix == ".gz":
            data = gzip.decompress(data)
        invocations = work / "invocations.json"
        invocations.write_bytes(data)
        expected = len(json.loads(data)["results"])
        for rival in args.rival:
            name, binary = rival.split("=", 1)
            if not name.replace("-", "").isalnum() or name == "bald":
                parser.error("invalid rival name")
            driver = work / name
            driver.mkdir()
            (driver / "ld").symlink_to(Path(binary).resolve())
            path = destination / f"captured-{name}.json"
            command = [
                sys.executable,
                str(ROOT / "bench-captured-apps.py"),
                "--capture-root-list",
                str(args.capture_root_list.resolve()),
                "--invocations-from",
                str(invocations),
                "--include-incomparable",
                "--linker-a",
                str(bald),
                "--linker-b",
                str(driver),
                "--name-a",
                "bald",
                "--name-b",
                name,
                "--runs",
                str(args.rounds),
                "--output-root",
                str(work / "captured-output"),
                "--json",
                str(path),
            ]
            subprocess.run(command, check=True)
            captured = json.loads(path.read_text())
            if len(captured["results"]) != expected:
                raise RuntimeError("captured corpus is incomplete")
            report["groups"][f"captured-{name}"] = str(path)
            report["group_wins"][f"captured-{name}"] = captured_all_wins(captured["results"])
            report_path.write_text(json.dumps(report, indent=2) + "\n")
        large = destination / "large-cpp.json"
        command = [
            sys.executable,
            str(ROOT / "bench-large-cpp.py"),
            "--suite",
            args.large_cpp_suite,
            "--inputs",
            str(args.large_cpp_inputs.resolve()),
            "--bald",
            str(args.bald.resolve()),
            "--json",
            str(large),
        ]
        if args.reference:
            command.extend(["--reference", str(args.reference.resolve())])
        for rival in args.rival:
            command.extend(["--rival", rival])
        subprocess.run(command, check=True)
        large_report = json.loads(large.read_text())
        if not large_report["complete"]:
            raise RuntimeError("large-C++ corpus is incomplete")
        report["groups"]["large-cpp"] = str(large)
        report["group_wins"]["large-cpp"] = large_report["all_wins"]
    report["complete"] = True
    report["all_wins"] = all(report["group_wins"].values())
    report["qualification"] = (
        "Timing completion; inspect errors, export audits and per-case intervals before claiming wins."
    )
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if not args.require_wins or report["all_wins"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
