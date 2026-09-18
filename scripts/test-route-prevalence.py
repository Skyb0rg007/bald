#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused tests for the real-build routing census tools."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
from pathlib import Path
from route_contract import MEASUREMENT


def load(name: str, filename: str):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPLAY = load("route_prevalence_replay", "route-prevalence-replay.py")
ANALYZE = load("route_prevalence_analyze", "route-prevalence-analyze.py")


def route_record(*, inputs: int, direct: int, estimated: int, workers: int) -> dict:
    return {
        "schema": "bald.workload-shape",
        "measurement": MEASUREMENT,
        "route": {
            "thread_source": "automatic",
            "requested_threads": None,
            "pool_lifecycle": "single",
            "bootstrap_workers": workers,
            "intermediate_workers": None,
            "workers": workers,
            "refinement_phase": None,
        },
        "command": {
            "inputs": inputs,
            "direct_files": direct,
            "libraries": inputs - direct,
            "frameworks": 0,
            "whole_archive_inputs": 0,
            "estimated_input_bytes": estimated,
        },
        "semantics": {
            "gc_sections": False,
            "icf": "none",
            "static": False,
            "pie": False,
            "shared": False,
            "relocatable": False,
            "incremental": False,
            "strip_all": False,
            "strip_debug": False,
            "compress_debug": "none",
            "build_id": False,
        },
        "expanded": {"units": inputs, "archive_members": 0},
        "extraction": {"archive_members_selected": 0},
        "live": {"objects": inputs},
        "result": {"output_bytes": 4096},
        "phases": [{"name": "write", "total_wall_ns": 1_000_000, "child_cpu_ns": 0, "child_minor_faults": 0}],
    }


def main() -> None:
    assert REPLAY.arguments_without_output(["a.o", "-o", "old", "-shared"]) == [
        "a.o",
        "-shared",
    ]
    assert REPLAY.arguments_without_output(["a.o", "-oold", "-pie"]) == [
        "a.o",
        "-pie",
    ]
    capture = {
        "compiler": "/usr/bin/cc",
        "cwd": "/tmp",
        "arguments": ["a.o", "-o", "one"],
    }
    changed_output = {**capture, "arguments": ["a.o", "-o", "two"]}
    assert REPLAY.command_identity(capture) == REPLAY.command_identity(changed_output)

    assert ANALYZE.classify(route_record(inputs=2, direct=2, estimated=1, workers=2)) == (
        "direct-2-under-4m"
    )
    assert ANALYZE.classify(route_record(inputs=2, direct=1, estimated=1, workers=4)) == (
        "other-2-under-4m"
    )
    assert ANALYZE.classify(
        route_record(inputs=300, direct=300, estimated=8 << 20, workers=8)
    ) == "moderate-byte-light"

    with tempfile.TemporaryDirectory() as temporary_text:
        root = Path(temporary_text)
        entries = []
        for index in range(3):
            record = route_record(
                inputs=300,
                direct=300,
                estimated=8 << 20,
                workers=8,
            )
            path = root / f"route-{index}.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(
                {
                    "status": "success",
                    "population": "test",
                    "project": f"project-{index}",
                    "capture": f"capture-{index}.json",
                    "command_identity": str(index),
                    "route_record": path.name,
                    "route_sha256": digest,
                }
            )
        manifest = {
            "schema": "bald.route-prevalence-census",
            "bald": {},
            "pgo_profile": {},
            "counts": {"success": 3},
            "entries": entries,
        }
        manifest_path = root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        report = ANALYZE.analyze(manifest_path)
        cell = report["cells"]["moderate-byte-light"]
        assert cell["invocations"] == 3
        assert cell["projects"] == 3
        assert cell["oracle_eligible"]
        assert len(cell["oracle_selections"]) == 2

    print("route-prevalence: OK")


if __name__ == "__main__":
    main()
