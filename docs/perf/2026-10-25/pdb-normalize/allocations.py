"""Compare normalization and full PDB allocation requests in frozen benches."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--before", required=True, type=Path)
parser.add_argument("--after", required=True, type=Path)
parser.add_argument("--output", required=True, type=Path)
args = parser.parse_args()
if args.output.exists():
    parser.error("output exists; choose a fresh evidence file")
report = {"binaries": {}, "cases": []}
for arm in ["before", "after"]:
    binary = getattr(args, arm).resolve() / "heap_info"
    report["binaries"][arm] = {
        "path": str(binary), "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
cases = ["virtual-" + case for case in (
    "empty", "lower", "upper", "normalized", "mixed", "slashes", "unicode", "nul",
    "1", "8", "15", "16", "17", "63", "64", "65", "255", "256", "257", "4096")]
cases += [f"injected-{count}" for count in [0, 1, 16, 64, 1024]]
cases += ["64-short", "16384-long", "65536-short"]
for case in cases:
    row = {"case": case}
    for arm in ["before", "after"]:
        binary = report["binaries"][arm]["path"]
        result = json.loads(subprocess.check_output(
            ["heap_info", case], executable=binary, text=True))
        repeated = json.loads(subprocess.check_output(
            ["heap_info", case], executable=binary, text=True))
        assert result == repeated, (case, arm, "nondeterministic counters")
        row[arm] = result
    for key in ["case", "size", "capacity", "fingerprint"]:
        assert row["before"][key] == row["after"][key], (case, key)
    before, after = row["before"], row["after"]
    if case.startswith("virtual-"):
        assert before["requested"] == after["requested"] * 2
        assert before["allocations"] == after["allocations"] * 2
        assert before["reallocations"] == after["reallocations"] == 0
    elif case.startswith("injected-"):
        count = int(case.split("-")[1])
        assert before["allocations"] - after["allocations"] == count
        assert before["reallocations"] == after["reallocations"]
    else:
        assert before == after, (case, "unrelated info-stream control changed")
    report["cases"].append(row)
args.output.write_text(json.dumps(report, indent=2) + "\n")
