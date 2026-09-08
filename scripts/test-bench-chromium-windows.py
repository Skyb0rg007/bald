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
                outputs.append({"path": str(path), "bytes": path.stat().st_size,
                                "sha256": benchmark.sha256(path)})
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

    def retain_all(self):
        for sample in self.samples:
            for output, suffix in zip(sample["outputs"], ("dll", "pdb", "lib")):
                Path(output["path"]).write_bytes(f"{suffix} round {sample['round']}".encode())
            with patch.object(benchmark.shutil, "disk_usage") as usage:
                usage.return_value.free = 100 * 1024**3
                benchmark.retain_sample_outputs(self.report, sample, self.root / "all-artifacts")

    def test_every_distinct_sample_survives_working_output_overwrite(self):
        self.retain_all()
        self.assertEqual(len(self.report["artifact_archive"]["files"]), 9)
        for output in self.samples[-1]["outputs"]:
            Path(output["path"]).write_bytes(b"later unrelated run")
        self.validate()
        benchmark.archive_final_outputs(self.path)
        saved = json.loads(self.path.read_text())
        self.assertTrue(saved["complete"])
        self.assertTrue(saved["artifact_archive"]["complete"])
        self.assertEqual(len(saved["artifact_archive"]["files"]), 9)

    def test_identical_content_reuses_independent_verified_copy(self):
        self.retain_all()
        benchmark.retain_sample_outputs(self.report, self.samples[-1], self.root / "all-artifacts")
        self.assertEqual(len(self.report["artifact_archive"]["files"]), 9)
        archived = benchmark.retained_path(self.report, "bald", self.samples[-1]["outputs"][0])
        archived.write_bytes(b"damaged archive")
        with self.assertRaisesRegex(RuntimeError, "Retained sample output has been replaced"):
            benchmark.retain_sample_outputs(self.report, self.samples[-1], self.root / "all-artifacts")

    def test_missing_early_artifact_cannot_be_certified_by_final_output(self):
        self.retain_all()
        del self.report["artifact_archive"]["files"][0]
        with self.assertRaisesRegex(RuntimeError, "archive is missing"):
            self.validate()
        self.assertFalse(json.loads(self.path.read_text())["complete"])

    def test_corrupt_early_artifact_invalidates_comparison(self):
        self.retain_all()
        benchmark.retained_path(self.report, "bald", self.samples[0]["outputs"][0]).write_bytes(b"bad")
        with self.assertRaisesRegex(RuntimeError, "Retained sample artifact has been replaced"):
            self.validate()
        self.assertFalse(json.loads(self.path.read_text())["complete"])

    def test_low_space_preserves_working_output(self):
        output = self.samples[-1]["outputs"][0]
        with patch.object(benchmark.shutil, "disk_usage") as usage:
            usage.return_value.free = 0
            with self.assertRaisesRegex(RuntimeError, "Insufficient archive space"):
                benchmark.retain_sample_outputs(self.report, self.samples[-1], self.root / "all-artifacts")
        self.assertEqual(benchmark.sha256(Path(output["path"])), output["sha256"])

    def test_archive_reaudit_failure_revokes_completion(self):
        self.retain_all()
        self.validate()
        benchmark.archive_final_outputs(self.path)
        benchmark.retained_path(self.report, "bald", self.samples[0]["outputs"][0]).write_bytes(b"bad")
        with self.assertRaisesRegex(RuntimeError, "Retained sample artifact has been replaced"):
            benchmark.archive_final_outputs(self.path)
        saved = json.loads(self.path.read_text())
        self.assertFalse(saved["complete"])
        self.assertFalse(saved["artifact_archive"]["complete"])

    def prepare_recovery(self):
        self.retain_all()
        self.input = self.root / "input.obj"
        self.input.write_bytes(b"pinned input")
        tool = self.root / "linker"
        tool.write_bytes(b"pinned linker")
        self.report.update(
            tools={"bald": {"path": str(tool), "sha256": benchmark.sha256(tool)}},
            artifact_directory=str(self.root / "all-artifacts"),
            response_sha256="a" * 64,
            input_inventory_sha256=benchmark.inventory([self.input]),
        )
        del self.report["finished_utc"]
        for i, sample in enumerate(self.samples):
            sample["elapsed_seconds"] = float(i + 1)
        # Simulate a space guard after the last link's validation, before its
        # PDB copy. All previous distinct outputs survive in the archive.
        output = self.samples[-1]["outputs"][1]
        benchmark.retained_path(self.report, "bald", output).unlink()
        self.report["artifact_archive"]["files"] = [
            item for item in self.report["artifact_archive"]["files"]
            if item["sha256"] != output["sha256"]]

    def recover(self):
        benchmark.save(self.path, self.report)
        with patch.object(benchmark, "capture_inputs", return_value=(None, None, None, None, [self.input])), \
                patch.object(benchmark, "run_probes", side_effect=AssertionError("must not rerun validation")), \
                patch.object(benchmark.shutil, "disk_usage") as usage:
            usage.return_value.free = 100 * 1024**3
            benchmark.finish_report(self.root, self.root, self.path)

    def test_final_archive_failure_recovers_without_changing_any_timing(self):
        self.prepare_recovery()
        self.recover()
        saved = json.loads(self.path.read_text())
        self.assertTrue(saved["complete"])
        self.assertTrue(saved["artifact_archive"]["complete"])
        self.assertEqual([s["elapsed_seconds"] for s in saved["samples"]], [1.0, 2.0, 3.0])
        self.assertEqual(saved["statistics_seconds"]["bald"]["mean"], 2.5)
        self.assertEqual(len(saved["artifact_archive"]["files"]), 9)
        recovery = saved["completion_recovery"]
        backup = Path(recovery["prior_report_path"])
        self.assertEqual(benchmark.sha256(backup), recovery["prior_report_sha256"])
        self.assertNotIn("finished_utc", json.loads(backup.read_text()))

    def test_recovery_rejects_missing_or_reordered_measurements(self):
        for mutation in ("missing", "reordered"):
            with self.subTest(mutation=mutation):
                self.prepare_recovery()
                if mutation == "missing":
                    self.report["samples"] = self.samples[:-1]
                else:
                    self.report["samples"] = [self.samples[1], self.samples[0], self.samples[2]]
                with self.assertRaisesRegex(RuntimeError, "scheduled measurement rounds"):
                    self.recover()
                self.report["samples"] = self.samples
                # Restore fixture fields for the next case.
                self.report["finished_utc"] = "unused"

    def test_recovery_rejects_replaced_unarchived_output(self):
        self.prepare_recovery()
        Path(self.samples[-1]["outputs"][1]["path"]).write_bytes(b"another link")
        with self.assertRaisesRegex(RuntimeError, "changed before retention"):
            self.recover()
        self.assertFalse(json.loads(self.path.read_text())["complete"])

    def test_recovery_rejects_changed_inputs(self):
        self.prepare_recovery()
        self.input.write_bytes(b"new object contents")
        with self.assertRaisesRegex(RuntimeError, "Inputs changed"):
            self.recover()

    def test_recovery_requires_original_native_validation(self):
        self.prepare_recovery()
        del self.samples[-1]["validation"]
        with self.assertRaisesRegex(RuntimeError, "already have matching native validation"):
            self.recover()


if __name__ == "__main__":
    unittest.main()
