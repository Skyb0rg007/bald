#!/usr/bin/env python3
"""Protect diagnostic validation reuse and source provenance."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location(
    "iteration", Path(__file__).with_name("bench-iterate-chromium-windows.py"))
iteration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iteration)


class IterationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.sample = {"exit_code": 0, "outputs": [{"sha256": x} for x in ("dll", "pdb", "lib")]}
        self.proof = {"runtime": {"exit_code": 0, "timed_out": False, "dll_sha256": "dll"},
                      "debug": {"passed": True, "dll_sha256": "dll", "pdb_sha256": "pdb"}}
        self.context = {"runtime": "original", "probes": "original"}
        self.cache = {}
        self.fresh = Mock(return_value=self.proof)

    def validate(self, force=False):
        return iteration.validate_sample(self.sample, self.context, self.cache,
                                         self.root / "iteration.json", self.fresh, force)

    def test_identical_outputs_and_context_reuse_successful_native_checks(self):
        self.assertEqual(self.validate()["mode"], "fresh")
        self.assertEqual(self.validate()["mode"], "reused")
        self.fresh.assert_called_once()
        self.assertEqual(self.validate(True)["mode"], "fresh")
        self.assertEqual(self.fresh.call_count, 2)

    def test_every_output_and_context_change_requires_fresh_validation(self):
        self.validate()
        original = copy.deepcopy(self.sample)
        for index in range(3):
            self.sample = copy.deepcopy(original)
            self.sample["outputs"][index]["sha256"] = "changed"
            fresh = copy.deepcopy(self.proof)
            if index == 0:
                fresh["runtime"]["dll_sha256"] = fresh["debug"]["dll_sha256"] = "changed"
            if index == 1:
                fresh["debug"]["pdb_sha256"] = "changed"
            self.fresh.return_value = fresh
            self.assertEqual(self.validate()["mode"], "fresh")
        self.sample = original
        self.fresh.return_value = self.proof
        self.context["runtime"] = "changed"
        self.assertEqual(self.validate()["mode"], "fresh")
        self.context["probes"] = "changed"
        self.assertEqual(self.validate()["mode"], "fresh")

    def test_invalid_cached_or_new_proof_cannot_certify_outputs(self):
        self.validate()
        key = next(iter(self.cache))
        self.cache[key]["validation"] = {"debug": {"passed": False}}
        self.assertEqual(self.validate()["mode"], "fresh")
        self.fresh.return_value = copy.deepcopy(self.proof)
        self.fresh.return_value["debug"]["pdb_sha256"] = "wrong"
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            self.validate(True)
        self.assertEqual(self.cache[key]["validation"], self.proof)

    def test_changed_source_bytes_with_preserved_mtime_invalidate_fingerprint(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "crates").mkdir()
        source = self.root / "crates" / "source.rs"
        source.write_text("before")
        before = iteration.source_fingerprint(self.root)
        stat = source.stat()
        source.write_text("after!")
        os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.assertNotEqual(before, iteration.source_fingerprint(self.root))
        subprocess.run(["git", "-C", str(self.root), "add", "crates"], check=True)
        before = iteration.source_fingerprint(self.root)
        source.unlink()
        self.assertNotEqual(before, iteration.source_fingerprint(self.root))

    def test_local_patched_dependencies_are_included_in_source_fingerprint(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        patch = self.root / "third-party" / "dependency" / "lib.rs"
        patch.parent.mkdir(parents=True)
        patch.write_text("before")
        before = iteration.source_fingerprint(self.root)
        patch.write_text("after!")
        self.assertNotEqual(before, iteration.source_fingerprint(self.root))

    def test_reference_requires_completed_comparison_with_matching_inputs(self):
        context = {"input_inventory_sha256": "inputs", "response_sha256": "response",
                   "chromium_revision": "revision"}
        path = self.root / "comparison-20260906" / "comparison.json"
        path.parent.mkdir()
        report = {**context, "complete": True, "all_samples_match_validated_dll_pdb": True,
                  "revision": "candidate", "medians_seconds": {"bald": 45, "rad": 30}}
        path.write_text(json.dumps(report))
        self.assertEqual(iteration.reference_report(self.root, context, None)["path"], str(path))
        for mutation in ({"complete": False}, {"kind": "iteration"},
                         {"all_samples_match_validated_dll_pdb": False},
                         {"input_inventory_sha256": "different"}, {"response_sha256": "different"}):
            path.write_text(json.dumps({**report, **mutation}))
            self.assertIsNone(iteration.reference_report(self.root, context, None))
            with self.assertRaisesRegex(RuntimeError, "completed comparison"):
                iteration.reference_report(self.root, context, path)

    def test_runtime_files_match_probe_selection_and_content_changes_invalidate(self):
        for name in ("chrome.exe", "support.dll", "chrome.dll", "chrome-bald-check.dll", "chrome-lld-repro.dll"):
            (self.root / name).write_text("before")
        (self.root / "locales").mkdir()
        (self.root / "locales" / "en.pak").write_text("locale")
        paths = iteration.runtime_files(self.root)
        self.assertEqual({p.name for p in paths}, {"chrome.exe", "support.dll", "en.pak"})
        before = iteration.content_inventory(paths, self.root)
        support = self.root / "support.dll"
        stat = support.stat()
        support.write_text("after!")
        os.utime(support, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        self.assertNotEqual(before, iteration.content_inventory(paths, self.root))

    def test_iteration_cannot_be_finalized_as_a_competitive_comparison(self):
        path = self.root / "iteration.json"
        path.write_text(json.dumps({"kind": "iteration", "complete": True}))
        with self.assertRaisesRegex(RuntimeError, "not a competitive comparison"):
            iteration.benchmark.validate_report(self.root, self.root, path)

    def test_build_lock_rejects_overlap_and_is_released(self):
        with iteration.benchmark.exclusive_build(self.root):
            with self.assertRaisesRegex(RuntimeError, "Another benchmark"):
                with iteration.benchmark.exclusive_build(self.root):
                    self.fail("overlapping benchmark was allowed")
        with iteration.benchmark.exclusive_build(self.root):
            pass


if __name__ == "__main__":
    unittest.main()
