#!/usr/bin/env python3
"""Ensure a comparison cannot certify overwritten or unvalidated outputs."""

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "benchmark", Path(__file__).with_name("bench-chromium-windows.py")
)
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


class ArtifactValidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.path = self.root / "comparison.json"
        self.samples = []
        for round_index in range(3):
            outputs = []
            for suffix in ("dll", "pdb", "lib"):
                path = self.root / f"chrome.{suffix}"
                path.write_bytes(f"{suffix} round {round_index}".encode())
                outputs.append({"path": str(path), "sha256": benchmark.sha256(path)})
            self.samples.append({
                "arm": "bald", "round": round_index, "warmup": round_index == 0,
                "exit_code": 0, "outputs": outputs,
                "validation": {
                    "runtime": {"exit_code": 0, "timed_out": False,
                                "dll_sha256": outputs[0]["sha256"].upper()},
                    "debug": {"passed": True, "dll_sha256": outputs[0]["sha256"].upper(),
                              "pdb_sha256": outputs[1]["sha256"].upper()},
                },
            })
        self.report = {
            "tools": {"bald": {}}, "orders": [["bald"], ["bald"]],
            "finished_utc": "2026-09-06T00:00:00Z", "samples": self.samples,
        }

    def validate(self):
        benchmark.save(self.path, self.report)
        benchmark.validate_report(self.root, self.root, self.path)

    def test_distinct_outputs_each_validated_before_replacement_are_accepted(self):
        with patch.object(benchmark, "run_probes", side_effect=AssertionError("unneeded probe")):
            self.validate()
        self.assertTrue(json.loads(self.path.read_text())["complete"])

    def test_overwritten_unvalidated_sample_cannot_borrow_final_validation(self):
        del self.samples[0]["validation"]
        with self.assertRaisesRegex(RuntimeError, "Earlier nonidentical outputs"):
            self.validate()
        self.assertFalse(json.loads(self.path.read_text())["complete"])

    def test_different_pdb_or_failed_debug_check_is_rejected(self):
        for mutation in ("pdb", "debug"):
            with self.subTest(mutation=mutation):
                saved = copy.deepcopy(self.samples[0]["validation"])
                debug = self.samples[0]["validation"]["debug"]
                if mutation == "pdb":
                    debug["pdb_sha256"] = self.samples[-1]["outputs"][1]["sha256"]
                else:
                    debug["passed"] = False
                with self.assertRaisesRegex(RuntimeError, "Earlier nonidentical outputs"):
                    self.validate()
                self.samples[0]["validation"] = saved

    def test_replaced_final_artifact_invalidates_previous_complete_report(self):
        self.report["complete"] = True
        Path(self.samples[-1]["outputs"][1]["path"]).write_bytes(b"replacement")
        with self.assertRaisesRegex(RuntimeError, "artifact has been replaced"):
            self.validate()
        self.assertFalse(json.loads(self.path.read_text())["complete"])

    def test_unfinished_measurement_cannot_be_finalized(self):
        del self.report["finished_utc"]
        with self.assertRaisesRegex(RuntimeError, "rounds have not completed"):
            self.validate()

    def test_archive_survives_in_place_replacement_and_can_be_revalidated(self):
        self.validate()
        benchmark.archive_final_outputs(self.path)
        report = json.loads(self.path.read_text())
        self.assertTrue(report["artifact_archive"]["complete"])
        self.assertEqual(len(report["artifact_archive"]["files"]), 3)
        for output in self.samples[-1]["outputs"]:
            Path(output["path"]).write_bytes(b"another diagnostic link")
        # Retained independent copies still carry the exact native evidence.
        benchmark.validate_report(self.root, self.root, self.path)
        benchmark.archive_final_outputs(self.path)
        self.assertTrue(json.loads(self.path.read_text())["complete"])

    def test_archive_cannot_certify_replaced_output_or_overwrite_retained_evidence(self):
        self.validate()
        original = Path(self.samples[-1]["outputs"][1]["path"])
        saved = original.read_bytes()
        original.write_bytes(b"replacement")
        with self.assertRaisesRegex(RuntimeError, "replaced before archiving"):
            benchmark.archive_final_outputs(self.path)
        self.assertFalse(json.loads(self.path.read_text())["artifact_archive"]["complete"])
        original.write_bytes(saved)
        benchmark.archive_final_outputs(self.path)
        archived = self.root / "artifacts" / "bald" / original.name
        archived.write_bytes(b"different retained evidence")
        with self.assertRaisesRegex(RuntimeError, "does not match the measured output"):
            benchmark.archive_final_outputs(self.path)
        self.assertEqual(archived.read_bytes(), b"different retained evidence")

    def test_unvalidated_comparison_cannot_archive_outputs(self):
        benchmark.save(self.path, self.report)
        with self.assertRaisesRegex(RuntimeError, "fully validated comparison"):
            benchmark.archive_final_outputs(self.path)
        self.assertFalse((self.root / "artifacts").exists())


if __name__ == "__main__":
    unittest.main()
