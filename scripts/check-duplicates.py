#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run the pinned token and syntax-tree clone scans; findings are advisory."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "scripts/node_modules/jscpd/run-jscpd.js"
VERSION = json.loads((ROOT / "scripts/package.json").read_text())["devDependencies"]["jscpd"]
NEAR_OPTIONS = [
    "--ignore-identifiers", "--ignore-literals", "--max-gap-lines", "2",
    "--similarity=0.85", "--min-nodes", "50",
]


def canonical_report(report: dict, root: Path, mode: str) -> dict:
    """Keep stable findings, with repository paths and a fixed pair orientation."""
    findings = []
    for duplicate in report["duplicates"]:
        files = []
        for key in ("firstFile", "secondFile"):
            source = duplicate[key]
            files.append({
                "path": Path(source["name"]).relative_to(root).as_posix(),
                "start": source["start"], "end": source["end"],
            })
        files.sort(key=lambda source: (source["path"], source["start"], source["end"]))
        finding = {key: duplicate[key] for key in (
            "format", "kind", "method", "similarity", "tokens", "lines",
        ) if key in duplicate}
        finding["files"] = files
        findings.append(finding)
    findings.sort(key=lambda finding: json.dumps(finding, sort_keys=True))
    return {
        "schema": 1, "scanner": f"jscpd {VERSION}", "mode": mode,
        "statistics": report["statistics"]["total"], "findings": findings,
    }


def scan(root: Path, output: Path, mode: str) -> dict:
    installed = subprocess.check_output(["node", str(LAUNCHER), "--version"], text=True).strip()
    if installed != f"jscpd {VERSION}":
        raise RuntimeError(f"Expected jscpd {VERSION}, got {installed}; run npm ci --prefix scripts")
    command = [
        "node", str(LAUNCHER), "--config", str(ROOT / ".jscpd.json"),
        "--workers", "1", "--absolute", "--fail-on-empty", "--silent",
        "--output", str(output),
    ]
    if mode == "near":
        command.extend(NEAR_OPTIONS)
    config = json.loads((ROOT / ".jscpd.json").read_text())
    command.extend(str(root / path) for path in config["path"])
    subprocess.run(command, cwd=root, check=True)
    report = json.loads((output / "jscpd-report.json").read_text())
    stable = canonical_report(report, root, mode)
    stable["configuration"] = config
    stable["options"] = ["--workers", "1"] + (NEAR_OPTIONS if mode == "near" else [])
    (output / "findings.json").write_text(json.dumps(stable, indent=2, sort_keys=True) + "\n")
    counts = Counter(finding["kind"] for finding in stable["findings"])
    print(f"{mode}: {dict(sorted(counts.items()))}; reports in {output}", flush=True)
    return stable


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("exact", "near", "all"), default="all")
    parser.add_argument("--output", type=Path, default=ROOT / "target/duplicate-code")
    arguments = parser.parse_args()
    if not LAUNCHER.is_file():
        parser.error("Install the pinned scanner first: npm ci --prefix scripts --ignore-scripts")
    modes = ("exact", "near") if arguments.mode == "all" else (arguments.mode,)
    for mode in modes:
        scan(ROOT, arguments.output.resolve() / mode, mode)


if __name__ == "__main__":
    main()
