#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Summarise one host's Mold README sessions as a Markdown case table.

    scripts/bench-qualify-report.py [--exclude-workload NAME ...] SESSION.json ... > cells.md

Each session gets its own Mold/Bald interval and verdict column; the summary
lists verdict counts, Holm family totals, geometric means and the A/A control
per session, and how far the sessions moved each case. Every session must
come from the same host: a cross-host column would invite comparisons the
runs cannot support. --exclude-workload leaves a workload out of the
table and summary, as for one the host cannot measure fairly.
"""

import json
import math
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_stats import holm  # noqa: E402


def load(path):
    with open(path) as file:
        report = json.load(file)
    cases = {
        cell["key"]: cell
        for cell in report["cells"]
        if cell.get("rival_over_bald")
    }
    return report, cases


def main():
    args = sys.argv[1:]
    excluded = set()
    while args[:1] == ["--exclude-workload"] and len(args) > 1:
        excluded.add(args[1])
        args = args[2:]
    if not args:
        raise SystemExit(__doc__)
    sessions = [load(path) for path in args]
    hosts = {report["host"]["node"] for report, _ in sessions}
    if len(hosts) != 1:
        raise SystemExit(f"sessions come from different hosts: {sorted(hosts)}")
    rival = next(iter(sessions[0][0]["binaries"].keys() - {"bald"}))
    keys = [
        key for key in sessions[0][1]
        if all(key in cases for _, cases in sessions) and key.split(".ext4.")[0] not in excluded
    ]
    names = [f"session {i}" for i in range(1, len(sessions) + 1)]

    print("| Session | Cases | Won | Lost | Parity | Inconclusive | Holm wins/losses "
          f"| {rival.title()}/Bald geomean | A/A control |")
    print("|---|---:|---:|---:|---:|---:|---|---:|---|")
    for name, (report, cases) in zip(names, sessions):
        verdicts = [cases[key]["rival_over_bald"][rival]["verdict"] for key in keys]
        # Holm over the cases shown, as the runner does over all of its own.
        tests = [cases[key]["rival_over_bald"][rival]["p"] for key in keys]
        family = {"wins": sum(holm([p["win"] for p in tests])),
                  "losses": sum(holm([p["loss"] for p in tests]))}
        geomean = math.exp(statistics.fmean(
            math.log(cases[key]["rival_over_bald"][rival]["ratio_ci"][0]) for key in keys
        ))
        control = ", ".join(
            f"{workload} {value['ratio_ci'][0]:.3f} {value['verdict']}"
            for workload, value in report.get("aa_control", {}).items()
        )
        print(f"| {name} | {len(keys)} | {verdicts.count('win')} | {verdicts.count('loss')} "
              f"| {verdicts.count('parity')} | {verdicts.count('inconclusive')} "
              f"| {family.get('wins', '-')}/{family.get('losses', '-')} | {geomean:.3f} "
              f"| {control or '-'} |")
    if len(sessions) > 1:
        moves = [
            math.log(sessions[-1][1][key]["rival_over_bald"][rival]["ratio_ci"][0]
                     / sessions[0][1][key]["rival_over_bald"][rival]["ratio_ci"][0])
            for key in keys
        ]
        outside = sum(
            1 for key in keys
            if not (sessions[-1][1][key]["rival_over_bald"][rival]["ratio_ci"][1]
                    <= sessions[0][1][key]["rival_over_bald"][rival]["ratio_ci"][0]
                    <= sessions[-1][1][key]["rival_over_bald"][rival]["ratio_ci"][2])
        )
        print()
        print(f"Between the first and last session, cases moved by a median factor of "
              f"{math.exp(statistics.median(moves)):.3f} (largest "
              f"{math.exp(max(map(abs, moves))):.3f}x); {outside} of {len(keys)} first-session "
              "estimates fall outside the last session's interval.")
    print()
    header = "| Workload | Output | Fork | Bald median | " + rival.title() + " median | "
    header += " | ".join(f"{rival.title()}/Bald, {name}" for name in names) + " | Verdicts |"
    print(header)
    print("|---|---|---|---:|---:|" + "---:|" * len(names) + "---|")
    for key in keys:
        workload, rest = key.split(".ext4.")
        output, fork = rest.split(".")
        first = sessions[0][1][key]
        intervals = []
        for _, cases in sessions:
            point, low, high = cases[key]["rival_over_bald"][rival]["ratio_ci"]
            intervals.append(f"{point:.3f} [{low:.3f}, {high:.3f}]")
        verdicts = "/".join(cases[key]["rival_over_bald"][rival]["verdict"] for _, cases in sessions)
        print(f"| {workload} | {output} | {fork} | {first['median_ms']['bald'] / 1000:.3f} s "
              f"| {first['median_ms'][rival] / 1000:.3f} s | " + " | ".join(intervals)
              + f" | {verdicts} |")


if __name__ == "__main__":
    main()
