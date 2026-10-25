#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise upstream suite routing and regression accounting without SDKs."""

import argparse
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from script_support import load_script
from upstream_testsuite import linker_shim, report, run

gold = load_script("difftest-gold-testsuite.py", "gold_suite_test")
ld64 = load_script("difftest-ld64-testsuite.py", "ld64_suite_test")


class UpstreamSuites(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="suite checks ")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)

    def executable(self, name, body):
        path = self.work / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
        return path

    def test_shim_preserves_arguments_exit_status_and_failed_link_trace(self):
        executable = self.executable("fake linker", 'printf "%s\\n" "$@"; exit 7')
        trace = self.work / "trace.jsonl"
        shim = linker_shim(self.work / "shim space", executable, trace)
        result = subprocess.run([str(shim), "-r", "file with space.o", "$literal"],
                                cwd=self.work, capture_output=True, text=True)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout.splitlines(), ["-r", "file with space.o", "$literal"])
        self.assertEqual(json.loads(trace.read_text())["args"],
                         ["-r", "file with space.o", "$literal"])

    def test_ld64_checks_all_markers_exit_status_and_actual_linking(self):
        self.assertEqual(ld64.verdict("PASS first\nFAIL later\n", 0, 1), "FAIL")
        self.assertEqual(ld64.verdict("PASS case\n", 2, 1), "FAIL")
        self.assertEqual(ld64.verdict("PASS case\n", 0, 0), "UNTESTED")
        self.assertEqual(ld64.verdict("building only\n", 0, 1), "UNTESTED")
        self.assertEqual(ld64.verdict("PASS case\n", 124, 1), "TIMEOUT")
        self.assertEqual(ld64.verdict("PASS case\n", 0, 1), "PASS")

    def test_ld64_runs_fresh_makefiles_through_direct_and_compiler_links(self):
        source = self.work / "source"
        for part in ("include", "bin"):
            (source / "unit-tests" / part).mkdir(parents=True)
        case = source / "unit-tests/test-cases/routing"
        case.mkdir(parents=True)
        (case / "Makefile").write_text(
            'all:\n\t@test ! -f stale\n\t@touch stale\n\t$(LD) input.o\n'
            '\t$(CC) input.o\n\t@echo "PASS routing"\n')
        driver = self.executable("fake-clang", 'for arg do\ncase "$arg" in\n'
                                 '--ld-path=*) exec "${arg#--ld-path=}" compiler.o;;\nesac\ndone\nexit 9')
        tools = {tool: str(driver) for tool in ("clang", "clang++", "as", "otool")}
        tools["sdk"] = "sdk with spaces"
        reference = self.executable("reference-exe", "exit 0")
        baseline = ld64.check(source, self.work, "reference", reference, ["arm64"], [], tools, 5)
        self.assertEqual(baseline["arm64/routing"]["status"], "PASS")
        self.assertEqual(baseline["arm64/routing"]["links"], 2)
        # Repeat the same side: the stale marker must not leak across runs.
        rerun = ld64.check(source, self.work, "reference", reference, ["arm64"], [], tools, 5)
        self.assertEqual(rerun["arm64/routing"]["status"], "PASS")
        failing = self.executable("candidate", "exit 1")
        candidate = ld64.check(source, self.work, "bald", failing, ["arm64"], [], tools, 5)
        self.assertEqual(candidate["arm64/routing"]["status"], "FAIL")
        self.assertEqual(candidate["arm64/routing"]["links"], 1)

    def test_gold_uses_automakes_literal_script_suffix_and_missing_is_not_pass(self):
        (self.work / "script.sh.trs").write_text(":test-result: PASS\n")
        (self.work / "program.trs").write_text(":test-result: SKIP\n")
        results = gold.verdicts(self.work, ["script.sh", "program", "missing"])
        self.assertEqual(results["script.sh"]["status"], "PASS")
        self.assertEqual(results["program"]["status"], "SKIP")
        self.assertEqual(results["missing"]["status"], "MISSING")

    def test_gold_runs_remaining_tests_after_fixture_failure_and_excludes_units(self):
        tree = self.work / "build"
        (tree / "gold").mkdir(parents=True)
        (tree / "gold/ld-new").write_text("placeholder")
        reference = self.executable("reference", "exit 0")
        # A tiny Automake-like suite: its aggregate fixture build fails, but
        # an independent behavior test can still execute and report PASS.
        makefile = ('TESTS = broken.sh working.sh object_unittest\n'
                    'check:\n\t./gcctestdir/ld input.o\n\t@false\n'
                    'check-TESTS:\n\t@echo ":test-result: FAIL" > broken.sh.trs\n'
                    '\t@echo ":test-result: PASS" > working.sh.trs\n')
        status = tree / "gold/config.status"
        status.write_text('#!/bin/sh\nmkdir -p testsuite/gcctestdir\n'
                          'ln -s ../../ld-new testsuite/gcctestdir/ld\n'
                          "cat > testsuite/Makefile <<'EOF'\n" + makefile + "EOF\n")
        status.chmod(0o755)
        # Darwin's temporary directory normally contains a symlink (/var).
        # Exercise that spelling on every host without weakening shim identity.
        alias = self.work / "work alias"
        alias.symlink_to(self.work, target_is_directory=True)
        found = gold.check(tree, alias, "reference", reference, 1, 5)
        self.assertEqual(set(found), {"broken.sh", "working.sh"})
        self.assertEqual(found["working.sh"]["status"], "PASS")
        self.assertEqual(json.loads((self.work / "reference-status.json").read_text())["fixture_build"], 2)

    def test_reference_failure_and_absent_candidate_cannot_make_gate_pass(self):
        reference = {"good": {"status": "PASS"}, "environment": {"status": "FAIL"}}
        candidate = {"environment": {"status": "PASS"}}
        args = argparse.Namespace(update=False, expect=None, report_only=False)
        self.assertEqual(report(self.work, reference, candidate, {}, args), 1)
        self.assertEqual((self.work / "findings.tsv").read_text(), "good\tMISSING\n")
        self.assertEqual((self.work / "bald-passes.txt").read_text(), "")
        args.report_only = True
        self.assertEqual(report(self.work, reference, candidate, {}, args), 0)
        with self.assertRaises(SystemExit):
            report(self.work, {"none": {"status": "FAIL"}}, candidate, {}, args)

    def test_gate_detects_reference_coverage_loss_and_only_updates_observed_passes(self):
        args = argparse.Namespace(update=True, expect=self.work / "gate.txt", report_only=False)
        reference = {"good": {"status": "PASS"}, "lost": {"status": "PASS"}}
        self.assertEqual(report(self.work, reference, reference, {}, args), 0)
        args.update = False
        current = {"good": {"status": "PASS"}, "lost": {"status": "SKIP"}}
        self.assertEqual(report(self.work, current, reference, {}, args), 1)
        args.update = True
        self.assertEqual(report(self.work, current, reference, {}, args), 0)
        self.assertEqual(args.expect.read_text(), "good\n")

    def test_timeout_is_failure_even_after_successful_output(self):
        executable = self.executable("hang", "echo PASS early\nexec sleep 30")
        log = self.work / "timeout.log"
        self.assertEqual(run([executable], self.work, log, timeout=0.1), 124)
        self.assertIn("HARNESS TIMEOUT", log.read_text())


if __name__ == "__main__":
    unittest.main()
