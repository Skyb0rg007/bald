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

ROOT = Path(__file__).resolve().parent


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
        default=ROOT / ("results/ext4-qualification-2026-09-20/mold-primary.json.gz"),
    )
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    destination = args.output_dir.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    report = {"complete": False, "groups": {}}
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
        large = destination / "large-cpp.json"
        command = [
            sys.executable,
            str(ROOT / "bench-large-cpp.py"),
            "--inputs",
            str(args.large_cpp_inputs.resolve()),
            "--bald",
            str(args.bald.resolve()),
            "--rounds",
            str(args.rounds),
            "--json",
            str(large),
        ]
        for rival in args.rival:
            command.extend(["--rival", rival])
        subprocess.run(command, check=True)
        if not json.loads(large.read_text())["complete"]:
            raise RuntimeError("large-C++ corpus is incomplete")
        report["groups"]["large-cpp"] = str(large)
    report["complete"] = True
    report["qualification"] = (
        "Timing completion; inspect errors, export audits and per-case intervals before claiming wins."
    )
    report_path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
