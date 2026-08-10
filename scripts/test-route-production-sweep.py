#!/usr/bin/env python3
"""End-to-end checks for forced production-sweep route lifecycles."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


SCRIPT = Path(__file__).with_name("route-production-sweep.py")
FAKE_LINKER = r'''#!/usr/bin/env python3
import json
import os
import sys
import time
from pathlib import Path

arguments = sys.argv[1:]
output_index = arguments.index("-o")
output = Path(arguments[output_index + 1])
output.write_bytes(b"identical fake link\n")

requested = next(
    (int(value.split("=", 1)[1]) for value in arguments if value.startswith("--threads=")),
    None,
)
rayon = os.environ.get("RAYON_NUM_THREADS")
bootstrap = os.environ.get("BALD_ROUTE_BOOTSTRAP_THREADS")
if bootstrap is not None:
    lifecycle = os.environ.get("BALD_ROUTE_POOL_LIFECYCLE", "fresh")
    bootstrap_workers = int(bootstrap)
    workers = requested
elif rayon is not None:
    lifecycle = "single"
    bootstrap_workers = int(rayon)
    workers = int(rayon)
else:
    adaptive = os.environ.get("FAKE_AUTOMATIC_FRESH") == "1"
    lifecycle = "fresh" if adaptive else "precreated"
    bootstrap_workers = 4
    workers = 16 if adaptive else 8
speculative_workers = 8 if lifecycle == "fresh" and bootstrap is None else None

record = {
    "workload_id": os.environ["BALD_ROUTE_WORKLOAD_ID"],
    "route": {
        "pool_lifecycle": lifecycle,
        "bootstrap_workers": bootstrap_workers,
        "workers": workers,
        "speculative_workers": speculative_workers,
    },
    "phases": [{"name": "write", "total_wall_ns": 100 + workers}],
}
record_dir = Path(os.environ["BALD_ROUTE_DIR"])
record_dir.mkdir(parents=True, exist_ok=True)
path = record_dir / f"route-{time.time_ns()}-{os.getpid()}.json"
path.write_text(json.dumps(record), encoding="utf-8")
'''


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="bald-production-sweep-test-") as text:
        root = Path(text)
        linker = root / "fake-linker.py"
        linker.write_text(FAKE_LINKER, encoding="utf-8")
        linker.chmod(0o755)
        records = root / "records"
        summary = root / "summary.json"
        completed = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--record-dir",
                str(records),
                "--summary",
                str(summary),
                "--runs",
                "1",
                "--seed",
                "7",
                "--single-workers",
                "8",
                "--paired-route",
                "12",
                "--route-workers",
                "12",
                "--route-lifecycle",
                "fresh",
                "--verify",
                "exists",
                "--",
                str(linker),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"production sweep failed:\n{completed.stdout}{completed.stderr}"
            )
        result = json.loads(summary.read_text(encoding="utf-8"))
        assert result["automatic_paired_control"]["control"] == "fresh-12"
        assert result["actions"]["fresh-12"]["route"] == ["fresh", 4, 12]
        assert result["actions"]["single-8"]["route"] == ["single", 8, 8]
        assert result["actions"]["automatic"]["route"] == ["precreated", 4, 8]
        assert result["actions"]["automatic"]["speculative_workers"] is None
        assert len(list(records.glob("route-*.json"))) == 3

        adaptive_records = root / "adaptive-records"
        adaptive_summary = root / "adaptive-summary.json"
        environment = os.environ.copy()
        environment["FAKE_AUTOMATIC_FRESH"] = "1"
        adaptive = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--record-dir",
                str(adaptive_records),
                "--summary",
                str(adaptive_summary),
                "--runs",
                "1",
                "--seed",
                "8",
                "--single-workers",
                "16",
                "--paired-single",
                "16",
                "--route-workers",
                "none",
                "--verify",
                "exists",
                "--",
                str(linker),
            ],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if adaptive.returncode != 0:
            raise RuntimeError(
                f"adaptive production sweep failed:\n"
                f"{adaptive.stdout}{adaptive.stderr}"
            )
        adaptive_result = json.loads(adaptive_summary.read_text(encoding="utf-8"))
        assert adaptive_result["actions"]["automatic"]["route"] == [
            "fresh",
            4,
            16,
        ]
        assert adaptive_result["actions"]["automatic"]["speculative_workers"] == 8
        assert len(list(adaptive_records.glob("route-*.json"))) == 2
    print("route-production-sweep: OK")


if __name__ == "__main__":
    main()
