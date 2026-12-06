#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check RAD suite routing, verdicts, isolation and timeout handling."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from script_support import load_script
import rad_windows_results
import upstream_testsuite

rad = load_script("difftest-rad-testsuite.py", "rad_suite_test")


def output(status="PASS", name="case", linker="/tools/radlink", code=0):
    return (f"[1/1] linker / {name} .......... \nInvoke: {{\n"
            f"  CMDL: {linker} input.obj /out:a.exe\n  WDIR: /case with spaces\n"
            f"  Exit: {code}\n}}\n\x1b[32m{status}\x1b[0m 1ms\n")


class RadSuiteChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="RAD suite checks ")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def test_original_terminal_status_and_case_are_required(self):
        self.assertEqual(rad.verdict(output(), 0, "case", 1), "PASS")
        for text in ("PASS\n", "Passed 1\n", "", output(name="other")):
            self.assertEqual(rad.verdict(text, 0, "case", 1), "MISSING")
        self.assertEqual(rad.verdict(output() + output(), 0, "case", 2), "MISSING")

    def test_timeout_crash_failure_skip_and_unit_checks_cannot_be_passes(self):
        for text, code, links, status in (
                (output(), 124, 1, "TIMEOUT"),
                (output(), -11, 1, "CRASH"),
                ("A fatal signal was received: Illegal instruction (4).", 1, 0, "CRASH"),
                ("--- Fatal Exception ---\nA\n", 1, 0, "CRASH"),
                ("wine: Unhandled page fault on read access", 5, 0, "CRASH"),
                (output(), 3, 1, "FAIL"),
                (output("FAIL"), 0, 1, "FAIL"),
                (output("CRASH"), 0, 1, "CRASH"),
                (output("SKIP"), 0, 0, "SKIP"),
                (output(), 0, 0, "UNTESTED")):
            with self.subTest(status=status):
                self.assertEqual(rad.verdict(text, code, "case", links), status)

    def test_trace_keeps_negative_links_and_ignores_compilers_and_similar_names(self):
        linker = Path("/tools with spaces/radlink.exe")
        text = (output(linker=str(linker), code=75)
                + output(linker=str(linker) + "-other") + output(linker="clang"))
        trace = rad.invocations(text, linker)
        self.assertEqual(len(trace), 1)
        self.assertEqual(trace[0]["returncode"], 75)
        self.assertEqual(trace[0]["cwd"], "/case with spaces")
        self.assertEqual(rad.verdict(output(code=75), 0, "case", 1), "PASS")

    def test_source_selection_includes_disabled_tests_and_rejects_typos(self):
        source = self.work / "src/linker/tests/linker_tests.c"
        source.parent.mkdir(parents=True)
        source.write_text("TEST(comdat_any)\nSKIP(comdat_other)\n#if 0\nTEST(disabled)\n#endif\n")
        self.assertEqual(rad.cases(self.work, ["linker/comdat_*"]), ["comdat_any", "comdat_other"])
        self.assertIn("disabled", rad.cases(self.work, []))
        with self.assertRaisesRegex(SystemExit, "no upstream RAD"):
            rad.cases(self.work, ["typo"])

    def test_windows_runner_flushes_the_list_before_exiting(self):
        source = self.work / "src/torture/torture.c"
        source.parent.mkdir(parents=True)
        source.write_bytes(b"      abort_self(0);\r\n")
        rad.flush_windows_test_listing(self.work)
        self.assertEqual(source.read_bytes(), b"      fflush(stdout);\r\n      abort_self(0);\r\n")

    def test_runs_selected_linker_in_fresh_artifacts_and_retains_failed_links(self):
        # A tiny process runner exercises the actual subprocess/log path on
        # every host, without needing a Windows SDK or the upstream build.
        tree = self.work / "tree"
        (tree / "build").mkdir(parents=True)
        runner = tree / "build/torture"
        runner.write_text(
            "import pathlib, sys\n"
            "linker = next(a[8:] for a in sys.argv if a.startswith('-linker:'))\n"
            "out = pathlib.Path(next(a[5:] for a in sys.argv if a.startswith('-out:')))\n"
            "assert not out.parent.joinpath('stale').exists()\n"
            "out.mkdir()\n"
            "print('[1/1] linker / case .......... ')\n"
            "print('Invoke: {\\n  CMDL: ' + linker + ' input.obj\\n  WDIR: ' + str(out) + '\\n  Exit: 7\\n}')\n"
            "print('\\x1b[32mPASS\\x1b[0m 1ms')\n")
        linker = self.work / "candidate linker.exe"
        (self.work / "bald/case").mkdir(parents=True)
        (self.work / "bald/case/stale").touch()

        def invoke(command, *args, **kwargs):
            self.assertIn(f"-linker:{linker}", command)
            self.assertIn("-cl:compiler with spaces", command)
            return upstream_testsuite.run([sys.executable, *command], *args, **kwargs)

        with patch.object(rad, "EXE", ""), patch.object(rad, "run", side_effect=invoke):
            found = rad.check(tree, self.work, "bald", linker, ["case", "inactive"],
                              {"case"}, 5, {"cl": "compiler with spaces"})
        self.assertEqual(found["linker/case"]["status"], "PASS")
        self.assertEqual(found["linker/inactive"]["status"], "SKIP")
        trace = json.loads((self.work / "bald/case/links.json").read_text())
        self.assertEqual(trace[0]["returncode"], 7)
        self.assertIn(str(linker), trace[0]["command"])

    def test_windows_failures_require_a_verified_outcome(self):
        def check(name, assertion, code, diagnostic):
            case = self.work / "bald" / name
            case.mkdir(parents=True, exist_ok=True)
            (case / "links.json").write_text(json.dumps([{"returncode": code}]))
            (case / "torture.log").write_text(f'{diagnostic}\n  ERROR: tree/linker_tests.c:42: condition: "{assertion}"\n')
            rad_windows_results.check_case(self.work, name, {"status": "PASS"}, {"status": "FAIL"}, {})

        error_code = "g_last_exit_code == LNK_Error_UnresolvedSymbol"
        check("link_undef", error_code, 1, "undefined symbol `undef`")
        for name, assertion, code, diagnostic in [
            ("new_case", error_code, 1, "undefined symbol `undef`"),
            ("link_undef", error_code, 0, "undefined symbol `undef`"),
            ("link_undef", error_code, 1, "invalid input"),
            ("link_undef", "something_else", 1, "undefined symbol `undef`"),
        ]:
            with self.subTest(name=name, assertion=assertion, code=code, diagnostic=diagnostic):
                with self.assertRaises(ValueError):
                    check(name, assertion, code, diagnostic)

        stale = "debug_p_sig_mismatch"
        reason = (
            "cannot use debug info for `b.obj` [LNK4099]: "
            "PCH signature mismatch for `a.obj`: expected 0xdeadbeef, got 0xcafebabe"
        )
        # The stale consumer links without its debug information, into a PDB.
        with self.assertRaisesRegex(ValueError, "produced no PDB"):
            check(stale, "found_error", 0, reason)
        artifacts = self.work / "bald" / stale / "artifacts" / stale
        artifacts.mkdir(parents=True)
        (artifacts / "a.pdb").touch()
        check(stale, "found_error", 0, reason)
        for assertion, code, diagnostic in [("g_last_exit_code == 0", 1, reason), ("found_error", 0, "")]:
            with self.subTest(assertion=assertion, code=code), self.assertRaises(ValueError):
                check(stale, assertion, code, diagnostic)

    def test_lld_outcomes_require_their_lld_link_replay(self):
        name = "gen_rrt"
        case = self.work / "bald" / name
        case.mkdir(parents=True)
        (case / "links.json").write_text(json.dumps([{"returncode": 1}]))
        (case / "torture.log").write_text(
            'unknown option /rad_type_server\n  ERROR: tree/linker_tests.c:1: condition: "g_last_exit_code == 0"\n')
        status = {"status": "PASS"}, {"status": "FAIL"}, {}
        rad_windows_results.check_case(self.work, name, *status, {name: {"status": "PASS"}})
        for replay in ({}, {name: {"status": "FAIL"}}):
            with self.subTest(replay=replay), self.assertRaisesRegex(ValueError, "lld-link replay"):
                rad_windows_results.check_case(self.work, name, *status, replay)
        # A case without a replay still needs its recorded diagnostic.
        case = self.work / "bald" / "undef_weak_lib"
        case.mkdir()
        (case / "links.json").write_text(json.dumps([{"returncode": 1}]))
        assertion = "g_last_exit_code == LNK_Error_UnresolvedSymbol"
        for diagnostic in ("absolute ADDR32NB relocation value", "duplicate symbol: w"):
            (case / "torture.log").write_text(
                f'{diagnostic}\n  ERROR: tree/linker_tests.c:1: condition: "{assertion}"\n')
            if diagnostic.startswith("absolute"):
                rad_windows_results.check_case(self.work, "undef_weak_lib", *status, {})
            else:
                with self.assertRaises(ValueError):
                    rad_windows_results.check_case(self.work, "undef_weak_lib", *status, {})

    def test_absolute_collision_requires_both_link_orders_even_on_upstream_pass(self):
        status = {"status": "PASS"}
        name = "abs_vs_common"
        case = self.work / "bald" / name
        case.mkdir(parents=True)
        def check(exits):
            (case / "links.json").write_text(json.dumps([{"returncode": code} for code in exits]))
            rad_windows_results.check_case(self.work, name, status, status, {})
        check([0, 1])
        for exits in ([1], [1, 1], [0, 0]):
            with self.subTest(exits=exits), self.assertRaises(ValueError):
                check(exits)

    def test_common_block_requires_two_valid_addresses(self):
        from rad_pe_compatibility import PE, common_block

        base, rva = 0x400000, 0x3000
        for a, b, size, valid in [(4, 8, 14, True), (16, 8, 19, True), (8, 8, 19, False),
                                  (2, 8, 14, False), (4, 16, 14, False), (0, 8, 14, False), (4, 8, 64, False)]:
            data = struct.pack("<I2xQx", base + rva + a, base + rva + b)
            sections = {".comm": (rva, size, b""), ".data": (0x2000, len(data), data)}
            with self.subTest(a=a, b=b, size=size), patch.object(PE, "pe_image_base", return_value=base), \
                    patch.object(PE, "pe_sections", return_value=sections):
                if valid:
                    common_block(self.work / "a.exe")
                else:
                    with self.assertRaises(ValueError):
                        common_block(self.work / "a.exe")

    def test_windows_gate_rejects_lost_coverage_and_bad_reference(self):
        for name, reference, candidate in [
            ("new_case", "SKIP", "SKIP"), ("new_case", "PASS", "UNTESTED"),
            ("new_case", "FAIL", "PASS"), ("link_undef", "PASS", "CRASH"),
            ("link_undef", "PASS", "TIMEOUT"), ("link_undef", "PASS", "MISSING"),
        ]:
            with self.subTest(name=name, reference=reference, candidate=candidate):
                with self.assertRaises(ValueError):
                    rad_windows_results.check_case(self.work, name, {"status": reference}, {"status": candidate}, {})
        rad_windows_results.check_case(self.work, "patch_cv_symbol_tree", {"status": "UNTESTED"}, {"status": "UNTESTED"}, {})

    def test_windows_timeout_terminates_the_process_tree_and_is_not_success(self):
        child = Mock(pid=42)
        child.wait.side_effect = [subprocess.TimeoutExpired(["torture"], 1), 0]
        child.poll.return_value = None
        with patch.object(upstream_testsuite, "os", SimpleNamespace(name="nt")), \
                patch.object(upstream_testsuite.subprocess, "Popen", return_value=child) as launch, \
                patch.object(upstream_testsuite.subprocess, "run") as kill:
            code = upstream_testsuite.run(["torture"], self.work, self.work / "timeout.log", timeout=1)
        self.assertEqual(code, 124)
        self.assertFalse(launch.call_args.kwargs["start_new_session"])
        self.assertEqual(kill.call_args.args[0], ["taskkill", "/PID", "42", "/T", "/F"])
        child.kill.assert_called_once()
        self.assertIn("HARNESS TIMEOUT", (self.work / "timeout.log").read_text())


if __name__ == "__main__":
    unittest.main()
