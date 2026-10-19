#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Full-matrix coverage, failure reporting and cross-target validation regressions."""

import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from large_cpp_corpus import (
    ARTICLE_WORKLOADS, MOLD_WORKLOADS as WORKLOADS,
    PINNED_MANIFEST as ARTICLE_MANIFEST, MOLD_MANIFEST as PINNED_MANIFEST,
)
from large_cpp_validate import (
    elf_identity, smoke, optional_reference_exports, validate_reused_bytes,
    runtime_environment,
)
from script_support import load_script


def load_runner():
    return load_script("bench-large-cpp.py", "large_cpp_runner")


def elf(machine=62):
    return b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 3, machine)


# The A/A control: three workloads, each a warm-up per arm and 8 rounds.
AA_LINKS = 3 * (2 + 8 * 2)

class MoldReadmeTests(unittest.TestCase):
    def test_explicit_driver_applies_to_matrix_and_controls(self):
        code, report, seen = self.run_matrix(extra=("--bald-flavor", "ld.lld"))
        self.assertEqual(code, 0)
        self.assertEqual(report["bald_flavor"], "ld.lld")
        self.assertTrue(all(value["flavor"] == "ld.lld"
                            for value in report["linker_flavors"].values()))
        self.assertTrue(all(Path(command[0]).name == "ld.lld"
                            for _, command in seen if command[0] != sys.executable))
        runner = load_runner()
        with self.assertRaisesRegex(RuntimeError, "bald_flavor changed"):
            runner.resume_report(dict(report, bald_flavor="auto"), report)

    def test_family_never_counts_unqualified_exports_as_wins(self):
        runner = load_runner()
        qualified = {"verdict": "win", "p": {"win": 0.001, "loss": 1.0}}
        invalid = {"verdict": "unqualified", "p": {"win": 0.0001, "loss": 1.0}}
        report = {"cells": [{"rival_over_bald": {"mold": qualified}},
                            {"rival_over_bald": {"mold": invalid}}]}
        runner.family_verdicts(report)
        self.assertEqual(qualified["family_verdict"], "win")
        self.assertEqual(invalid["family_verdict"], "unqualified")
        self.assertEqual(report["family"]["comparisons"], 1)
        self.assertEqual(report["family"]["wins"], 1)
        self.assertEqual(report["family"]["unqualified"], 1)
        runner.family_verdicts({"cells": [{"rival_over_bald": {"mold": invalid}}]})
        failed = {"verdict": "unqualified", "reason": "preflight runtime failure"}
        report = {"cells": [{"rival_over_bald": {"wild": failed}}]}
        runner.family_verdicts(report)
        self.assertEqual(report["family"]["unqualified"], 1)
        self.assertEqual(report["family"]["wins"], 0)

    def test_family_accounts_for_each_possible_stopping_look(self):
        runner = load_runner()
        for look, expected in [(4, "not established"), (8, "not established"), (12, "win")]:
            with self.subTest(look=look):
                value = {"verdict": "win", "p": {"win": 0.006, "loss": 1.0}}
                cell = {"early_stop_round": look, "rival_over_bald": {"mold": value}}
                report = {"cells": [cell]}
                runner.family_verdicts(report)
                self.assertEqual(value["family_verdict"], expected)
                self.assertEqual(value["p"]["win"], 0.006, "retain raw fixed-n p-values")

    def test_family_tests_win_and_loss_directions_together(self):
        runner = load_runner()
        # At the final look, .0098 / .7 = .014. Separate two-test families
        # would accept both effects; one four-test family must accept neither.
        win = {"verdict": "win", "p": {"win": 0.0098, "loss": 1.0}}
        loss = {"verdict": "loss", "p": {"win": 1.0, "loss": 0.0098}}
        report = {"cells": [{"rival_over_bald": {"mold": value}} for value in (win, loss)]}
        runner.family_verdicts(report)
        self.assertEqual(report["family"]["hypotheses"], 4)
        self.assertEqual(report["family"]["wins"], 0)
        self.assertEqual(report["family"]["losses"], 0)

    def test_family_rejects_mismatched_stopping_metadata(self):
        runner = load_runner()
        value = {"verdict": "win", "p": {"win": 0.0, "loss": 1.0}}
        report = {"cells": [{"early_stop_round": 4, "rival_over_bald": {"mold": value},
                             "samples": [{"arm": "bald", "round": 0}]}]}
        with self.assertRaisesRegex(ValueError, "sample count"):
            runner.family_verdicts(report)
        del report["cells"][0]["samples"]
        report["cells"][0]["early_stop_round"] = 6
        with self.assertRaisesRegex(ValueError, "predeclared looks"):
            runner.family_verdicts(report)

    def test_failed_aa_control_cannot_pass_win_gate(self):
        for control in [(1.0, 0.98, 1.02), (1.03, 1.02, 1.04)]:
            with self.subTest(control=control):
                code, report, _ = self.run_matrix(aa_ratio=control)
                self.assertEqual(code, 2)
                self.assertTrue(report["complete"])
                self.assertEqual(report["family"]["wins"], 84)
                self.assertFalse(report["aa_qualified"])
                self.assertFalse(report["all_wins"])

    def test_win_gate_requires_family_adjustment(self):
        code, report, _ = self.run_matrix(win_p=0.01)
        self.assertEqual(code, 2)
        self.assertTrue(report["aa_qualified"])
        self.assertTrue(all(value["verdict"] == "win" for cell in report["cells"]
                            for value in cell["rival_over_bald"].values()))
        self.assertEqual(report["family"]["wins"], 0)
        self.assertFalse(report["all_wins"])

    def test_predeclared_aa_rounds_are_recorded_and_fixed_on_resume(self):
        code, report, seen = self.run_matrix(extra=("--aa-rounds", "12"))
        self.assertEqual(code, 0)
        self.assertTrue(report["aa_qualified"])
        self.assertEqual(report["aa_rounds"], 12)
        self.assertTrue(all(control["rounds"] == 12 for control in report["aa_control"].values()))
        self.assertEqual(len(seen), 84 * 2 * 4 + 21 * 2 + 3 * (2 + 12 * 2))
        with self.assertRaisesRegex(RuntimeError, "aa_rounds changed"):
            load_runner().resume_report(dict(report, aa_rounds=8), report)

    def test_legacy_implicit_eight_round_control_can_resume(self):
        _, report, _ = self.run_matrix()
        legacy = dict(report)
        del legacy["aa_rounds"]
        self.assertEqual(load_runner().resume_report(legacy, report)["aa_rounds"], 8)

    def test_fixed_rounds_run_every_pair_and_cannot_extend_on_resume(self):
        code, report, seen = self.run_matrix(extra=("--fixed-rounds", "24"))
        self.assertEqual(code, 0)
        self.assertEqual(report["rounds"], 24)
        self.assertEqual(report["interim_alpha"], {})
        self.assertEqual(report["final_alpha"], 0.05)
        self.assertEqual(len(seen), 84 * 2 * 24 + 21 * 2 + AA_LINKS)
        self.assertTrue(all("early_stop_round" not in cell for cell in report["cells"]))
        runner = load_runner()
        with self.assertRaisesRegex(RuntimeError, "rounds changed"):
            runner.resume_report(dict(report, rounds=48), report)
        with self.assertRaisesRegex(RuntimeError, "interim_alpha changed"):
            runner.resume_report(dict(report, interim_alpha={"4": 0.005}), report)

    def test_extra_runtime_libraries_apply_to_non_blender_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            extra = [root / "first", root / "second"]
            for workload in ("chrome-debug-x86_64", "clang-release", "blender-release"):
                env = runtime_environment(workload, root, root, extra)
                paths = env["LD_LIBRARY_PATH"].split(os.pathsep)
                self.assertEqual(paths[-2:], list(map(str, extra)))
                if workload.startswith("blender"):
                    self.assertEqual(paths[0], str(root / (workload + "-libs")))

    def test_unspecified_runtime_libraries_do_not_inherit_ambient_tuning(self):
        with patch.dict("os.environ", {"LD_LIBRARY_PATH": "/ambient"}):
            env = runtime_environment("chrome-debug-x86_64", Path("."), Path("."))
        self.assertNotIn("LD_LIBRARY_PATH", env)

    def test_atomic_output_replacement_preserves_bytes_but_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "out"
            original = b"linked bytes"

            def replace(command, **kwargs):
                pending = root / "new"
                pending.write_bytes(original)
                pending.replace(output)

            with patch("large_cpp_validate.subprocess.run", side_effect=replace):
                output.write_bytes(original)
                with self.assertRaisesRegex(RuntimeError, "inode was replaced"):
                    validate_reused_bytes([], root, output, {})
                result = validate_reused_bytes([], root, output, {}, require_same_inode=False)
                self.assertFalse(result["inode_retained"])
                self.assertEqual(result["poisoned_reuse"], "passed")

    def test_resume_keeps_scored_cells_and_rejects_changed_binaries(self):
        import copy
        runner = load_runner()
        _, report, _ = self.run_matrix()
        previous = copy.deepcopy(report)
        previous["cells"].append({"key": "unfinished", "rival_over_bald": {}})
        previous["failures"] = {"firefox-debug": "old check failed"}
        result = runner.resume_report(previous, report)
        self.assertEqual(len(result["cells"]), 84)
        self.assertFalse(result["complete"])
        self.assertEqual(result["failures"], {})
        self.assertIn("firefox-debug", result["resumed_runs"][-1]["previous_failures"])
        changed = copy.deepcopy(report)
        changed["binaries"]["bald"]["sha256"] = "different"
        with self.assertRaisesRegex(RuntimeError, "binaries changed"):
            runner.resume_report(report, changed)
        broken = copy.deepcopy(report)
        broken["cells"][0]["samples"].pop()
        with self.assertRaisesRegex(RuntimeError, "incomplete samples"):
            runner.resume_report(broken, report)

    def test_settle_lasts_as_long_as_the_previous_link_up_to_the_cap(self):
        runner = load_runner()
        pauses = []
        with patch.object(runner, "busy_cores", side_effect=lambda w: pauses.append(w) or 0.0):
            runner.settle(1.5, 200.0)
            runner.settle(1.5, 4000.0)
            runner.settle(1.5, None)
            runner.settle(0.0, 4000.0)
            runner.settle(1.5, 10.0)
        # The pause is the quiet-host measurement window, at least 0.05 s.
        self.assertEqual(pauses, [0.2, 1.5, 1.5, 0.05, 0.05])

    def test_an_excluded_workload_is_left_out_and_recorded(self):
        code, report, _ = self.run_matrix(extra=("--exclude-workload", "tensorflow-debug"))
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"])
        self.assertEqual(report["excluded_workloads"], ["tensorflow-debug"])
        self.assertEqual(report["expected_cells"], 80)
        self.assertNotIn("tensorflow-debug", {c["key"].split(".ext4")[0] for c in report["cells"]})

    def test_subset_report_records_verification_scope_and_storage_guard(self):
        code, report, _ = self.run_matrix(extra=("--workload", "clang-release",
                                               "--minimum-output-free-gib", "2"))
        self.assertEqual(code, 0)
        self.assertEqual(report["input_inventory_workloads"], ["clang-release"])
        self.assertEqual(report["expected_cells"], 4)
        self.assertEqual(report["minimum_output_free_gib"], 2)

    def test_fresh_only_diagnostic_discards_outputs_between_arms(self):
        code, report, _ = self.run_matrix(extra=("--workload", "clang-release",
            "--case", "fresh.fork", "--discard-fresh-outputs"))
        self.assertEqual(code, 0)
        self.assertEqual(report["expected_cells"], 1)
        self.assertEqual(report["cases"], ["fresh.fork"])
        self.assertTrue(report["discard_fresh_outputs"])
        self.assertTrue(report["cells"][0]["key"].endswith(".fresh.fork"))

    def test_default_fresh_looks_and_controls_never_retain_a_rival_image(self):
        code, report, _ = self.run_matrix(
            extra=("--workload", "tensorflow-debug", "--case", "fresh.no-fork"),
            fresh_isolation=True)
        self.assertEqual(code, 0)
        self.assertIn("unlink after each", report["fresh_output_lifecycle"])

    def test_reuse_seeds_are_outside_scored_samples_and_old_lifecycle_cannot_resume(self):
        code, report, _ = self.run_matrix()
        self.assertEqual(code, 0)
        self.assertEqual(sum(len(cell.get("seed_links", {})) for cell in report["cells"]), 42)
        self.assertTrue(all(not seed["scored"] for cell in report["cells"]
                            for seed in cell.get("seed_links", {}).values()))
        self.assertEqual(sum(s["round"] >= 0 for cell in report["cells"]
                             for s in cell["samples"]), 84 * 2 * 4)
        with self.assertRaisesRegex(RuntimeError, "schema changed"):
            load_runner().resume_report(dict(report, schema="bald.large-cpp.v2"), report)

    def test_output_space_gate_refuses_a_nearly_full_disk(self):
        import bench_host
        from types import SimpleNamespace

        def disk(free_blocks):
            return SimpleNamespace(f_bavail=free_blocks, f_blocks=1 << 20, f_frsize=1 << 20)

        # 1 TiB filesystems: 200 GiB free passes, 50 GiB (5%) does not.
        with patch.object(bench_host.os, "statvfs", return_value=disk(200 << 10)):
            self.assertEqual(bench_host.assert_output_space(Path("/"))["free_bytes"], 200 << 30)
        with patch.object(bench_host.os, "statvfs", return_value=disk(50 << 10)):
            with self.assertRaisesRegex(RuntimeError, "free"):
                bench_host.assert_output_space(Path("/"))

    def test_reference_boundary_exceptions_are_limited_to_tensorflow(self):
        boundaries = {"__start_linkarr_upb_AllExts", "__stop_linkarr_upb_AllExts"}
        for workload in WORKLOADS:
            exceptions = optional_reference_exports(workload)
            self.assertEqual(bool(exceptions & boundaries), workload.startswith("tensorflow-"))
            self.assertNotIn("__start_items", exceptions)

    def test_all_readme_rows_are_selected_once(self):
        self.assertEqual(len(WORKLOADS), 21)
        self.assertEqual(len(set(WORKLOADS)), 21)
        self.assertTrue(set(ARTICLE_WORKLOADS) < set(WORKLOADS))
        self.assertEqual({w for w in WORKLOADS if w.endswith("arm64")}, {
            "chrome-debug-arm64", "chrome-release-arm64", "firefox-debug-arm64",
        })
        for program in ("blender", "clang", "clickhouse", "firefox", "godot",
                        "libmergedlo.so", "pytorch", "tensorflow"):
            self.assertTrue({program + "-debug", program + "-release"} <= set(WORKLOADS))

    def test_pinned_manifest_covers_all_rows_and_preserves_article_inputs(self):
        full = json.loads(gzip.decompress(PINNED_MANIFEST.read_bytes()))
        article = json.loads(gzip.decompress(ARTICLE_MANIFEST.read_bytes()))
        self.assertEqual({name.split("/")[0] for name in full["files"]}, set(WORKLOADS))
        for workload in WORKLOADS:
            self.assertIn(workload + "/rsp", full["files"])
        for name, digest in article["files"].items():
            self.assertEqual(full["files"][name], digest, name)

    def test_shared_and_cross_outputs_are_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "lib.so"
            output.write_bytes(elf())
            with patch("large_cpp_validate.platform.machine", return_value="x86_64"), \
                 patch("large_cpp_validate.shutil.which", return_value="/usr/bin/qemu"), \
                 patch("large_cpp_validate.subprocess.run") as execute:
                result = smoke("firefox-debug", output, {}, root)
                self.assertEqual(result["status"], "not-run")
                output.write_bytes(elf(183))
                self.assertEqual(elf_identity(output)["machine"], 183)
                result = smoke("chrome-release-arm64", output, {}, root)
                self.assertEqual(result["reason"], "cross-target output")
                result = smoke("firefox-debug-arm64", output, {}, root, root / "arm64")
                self.assertEqual(result["reason"], "requires application runtime")
                execute.assert_not_called()
                output.write_bytes(b"not ELF")
                with self.assertRaisesRegex(ValueError, "ELF"):
                    smoke("firefox-debug", output, {}, root)

    def test_chromium_and_arm64_outputs_run_their_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "chrome"
            done = subprocess.CompletedProcess([], 0, "Chromium 1\n", "")
            with patch("large_cpp_validate.platform.machine", return_value="x86_64"), \
                 patch("large_cpp_validate.shutil.which", return_value="/usr/bin/qemu"), \
                 patch("large_cpp_validate.subprocess.run", return_value=done) as execute:
                output.write_bytes(elf())
                self.assertEqual(smoke("chrome-release-x86_64", output, {}, root)["status"],
                                 "passed")
                self.assertEqual(execute.call_args.args[0], [str(output), "--version"])
                output.write_bytes(elf(183))
                result = smoke("chrome-release-arm64", output, {}, root, root / "arm64")
                self.assertEqual((result["status"], result["emulator"]),
                                 ("passed", "qemu-aarch64-static"))
                self.assertEqual(execute.call_args.args[0], [
                    "qemu-aarch64-static", "-L", str(root / "arm64"), str(output), "--version",
                ])
            with patch("large_cpp_validate.platform.machine", return_value="x86_64"), \
                 patch("large_cpp_validate.shutil.which", return_value=None):
                result = smoke("chrome-release-arm64", output, {}, root, root / "arm64")
                self.assertEqual(result["reason"], "qemu-aarch64-static unavailable")

    def test_crel_probe_checks_relocated_bytes_not_just_exit_status(self):
        from elf_crel_probe import validate_crel_support

        def linker(command, **kwargs):
            data = bytearray(272)
            data[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<QQ", data, 24, 0x400108, 64)
            struct.pack_into("<HH", data, 54, 56, 1)
            struct.pack_into("<IIQQQQQQ", data, 64, 1, 6, 256, 0x400100, 0, 16, 16, 8)
            struct.pack_into("<Q", data, 256, relocated)
            Path(command[-1]).write_bytes(data)
            return subprocess.CompletedProcess(command, 0, "", "")

        for relocated in (0, 0x400108):
            with patch("elf_crel_probe.subprocess.run", side_effect=linker):
                if relocated:
                    self.assertEqual(validate_crel_support("reference", {})["status"], "passed")
                else:
                    with self.assertRaisesRegex(RuntimeError, "not applied"):
                        validate_crel_support("reference", {})

    def test_untimed_rival_failure_preserves_other_arms_and_aa(self):
        extra = ("--rival", "wild=" + sys.executable, "--fixed-rounds", "12",
                 "--isolate-rival-failures")
        code, report, _ = self.run_matrix(failing="blender-debug", failing_arm="wild", extra=extra)
        self.assertEqual(code, 2, "a rejected rival must prevent the all-wins gate")
        self.assertTrue(report["complete"])
        self.assertTrue(report["aa_qualified"], "rival failure must not remove Bald's A/A workload")
        self.assertFalse(report["all_wins"])
        self.assertEqual(report["failures"], {})
        self.assertEqual(report["family"]["unqualified"], 4)
        for cell in report["cells"]:
            if not cell["key"].startswith("blender-debug."):
                continue
            self.assertEqual(set(cell["median_ms"]), {"bald", "mold"})
            self.assertEqual(cell["rival_over_bald"]["wild"]["family_verdict"], "unqualified")
            self.assertEqual(cell["rival_over_bald"]["mold"]["family_verdict"], "win")
            self.assertFalse(any(row["arm"] == "wild" for row in cell["samples"]))
            measured = [row for row in cell["samples"] if row["round"] >= 0]
            self.assertEqual(len(measured), 24)
            self.assertTrue(all(set(order) == {"bald", "mold"} for order in cell["orders"]))
            for arm in ["bald", "mold"]:
                positions = [order.index(arm) for order in cell["orders"][-12:]]
                self.assertEqual(positions.count(0), 6)
                self.assertEqual(positions.count(1), 6)

    def test_rival_isolation_never_suppresses_bald_or_measured_failures(self):
        extra = ("--rival", "wild=" + sys.executable, "--fixed-rounds", "12",
                 "--isolate-rival-failures")
        for options in [{"failing_arm": "bald"}, {"late_failure_arm": "wild"}]:
            with self.subTest(options=options):
                code, report, _ = self.run_matrix(failing="blender-debug", extra=extra, **options)
                self.assertEqual(code, 2)
                self.assertFalse(report["complete"])
                self.assertIn("blender-debug", report["failures"])
                self.assertFalse(report["all_wins"])

    def test_isolated_cells_resume_without_retrying_failed_rivals(self):
        extra = ("--rival", "wild=" + sys.executable, "--fixed-rounds", "12",
                 "--isolate-rival-failures")
        code, report, seen = self.run_matrix(failing="blender-debug", failing_arm="wild",
                                            extra=extra, resume=True)
        self.assertEqual(code, 2)
        self.assertEqual(seen, [])
        self.assertEqual(len(report["cells"]), 84)
        self.assertTrue(report["aa_qualified"])
        runner = load_runner()
        with self.assertRaisesRegex(RuntimeError, "isolate_rival_failures changed"):
            runner.resume_report(dict(report, isolate_rival_failures=False), report)
        tampered = json.loads(json.dumps(report))
        cell = next(c for c in tampered["cells"] if c["key"].startswith("blender-debug."))
        cell["samples"].append({"round": 0, "arm": "wild", "ms": 0.1})
        with self.assertRaisesRegex(RuntimeError, "rejected after measured samples"):
            runner.resume_report(tampered, report)

    def test_preflight_runtime_failure_keeps_proof_but_never_a_timing(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cwd = root / "blender-debug"
            cwd.mkdir()
            def run(command, **kwargs):
                Path(command[command.index("-o") + 1]).write_bytes(elf())
                return 1.0, 0, True, ""
            with contextlib.ExitStack() as stack:
                for name, value in {"run": run, "assert_no_compilers": lambda: None,
                                    "dynamic_exports": lambda *a: {"exported"},
                                    "smoke": lambda *a: {"status": "failed", "exit_code": -11}}.items():
                    stack.enter_context(patch.object(runner, name, value))
                rejected, validated, receipts = runner.preflight_rivals(
                    {"bald": "bald", "wild": "wild"}, cwd, root, {}, {}, None,
                    {"class": 2, "endianness": 1, "type": 3, "machine": 62}, {"exported"})
            self.assertEqual(set(rejected), {"wild"})
            self.assertEqual(validated, {})
            self.assertFalse(receipts["wild"]["scored"])
            self.assertEqual(receipts["wild"]["validation"]["runtime"]["exit_code"], -11)
            self.assertEqual(receipts["wild"]["validation"]["missing_exports"], [])
            self.assertFalse((root / "wild.preflight").exists())

    def test_preflight_compiler_interference_is_never_a_rival_failure(self):
        runner = load_runner()
        with patch.object(runner, "assert_no_compilers", side_effect=RuntimeError("compiler interference")):
            with self.assertRaisesRegex(RuntimeError, "compiler interference"):
                runner.preflight_rivals({"bald": "bald", "wild": "wild"}, Path("workload"),
                                        Path("unused"), {}, {}, None, {}, set())

    def run_matrix(self, failing=None, ratio=(2.0, 1.9, 2.1), atomic_replacement=False,
                   resume=False, rerun=False, extra=(), aa_ratio=(1.0, 0.999, 1.001), win_p=0.0,
                   fresh_isolation=False, failing_arm=None, late_failure_arm=None):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs"
            for workload in WORKLOADS:
                (inputs / workload).mkdir(parents=True)
                # Chromium's links carry ld.lld-only options; the rest do not.
                (inputs / workload / "rsp").write_text(
                    "--icf=all\ninput.o\n" if workload.startswith("chrome-") else
                    "-z\nrelro\ninput.o\n")
            report_path = root / "report.json"
            seen = []
            measuring_aa = False

            def link(command, **kwargs):
                cwd = kwargs.get("cwd")
                output = Path(command[command.index("-o") + 1])
                arm = output.stem.split(".")[0]
                if (cwd and cwd.name == failing and late_failure_arm is None
                        and (failing_arm is None or arm == failing_arm)):
                    raise subprocess.CalledProcessError(1, command, stderr=b"unsupported input")
                if fresh_isolation:
                    others = [path for path in output.parent.glob("*.out") if path != output]
                    self.assertEqual(others, [], "fresh arm inherited a retained rival image")
                pending = output.with_suffix(".new") if atomic_replacement else output
                pending.write_bytes(elf(183 if cwd and cwd.name.endswith("arm64") else 62))
                if atomic_replacement:
                    pending.replace(output)
                return subprocess.CompletedProcess(command, 0)

            traced = []

            def trace(command, **kwargs):
                traced.append(command)
                link(command, **kwargs)
                kwargs["trace"].write_text("trace")
                return 0, "", [kwargs["cwd"] / "rsp"]

            def measure(command, **kwargs):
                nonlocal measuring_aa
                output = Path(command[command.index("-o") + 1])
                measuring_aa = any(part.startswith("aa-") for part in output.parts)
                if "--discard-fresh-outputs" in extra and output.stem in ("bald", "mold"):
                    other = "mold.out" if output.stem == "bald" else "bald.out"
                    self.assertFalse(output.with_name(other).exists())
                seen.append((kwargs["cwd"].name, tuple(command)))
                if (late_failure_arm == output.stem and kwargs["cwd"].name == failing
                        and output.suffix == ".out" and not measuring_aa):
                    raise RuntimeError("measured rival failure")
                link(command, **kwargs)
                return 1.0, 0, True, ""

            argv = ["bench", "--inputs", str(inputs), "--bald", sys.executable,
                    "--rival", "mold=" + sys.executable, "--reference", sys.executable,
                    "--output-root", str(root), "--json", str(report_path),
                    "--require-wins", *extra]
            with contextlib.ExitStack() as stack:
                for name, value in {
                    "verify_inventory": lambda *a: "pinned",
                    "runtime_environment": lambda *a: {},
                    "trace_command_inputs": trace,
                    "dynamic_exports": lambda *a: {"exported"},
                    "smoke": lambda *a: {"status": "passed"},
                    "run": measure,
                    "assert_no_compilers": lambda: None,
                    "assert_output_space": lambda *a: {},
                    "validate_crel_support": lambda *a: {"status": "passed"},
                    "output_controls": lambda *a: {},
                    "paired_ratio": lambda *a, **k: aa_ratio if measuring_aa else ratio,
                    "one_sided_p": lambda *a, **k: {
                        "win": win_p if ratio[1] > 1.01 else 1.0,
                        "loss": 0.0 if ratio[2] < 0.99 else 1.0,
                    },
                    "wait_for_quiet_host": lambda *a, **k: 0.0,
                    "busy_cores": lambda *a, **k: 0.0,
                }.items():
                    stack.enter_context(patch.object(runner, name, value))
                stack.enter_context(patch.object(runner.subprocess, "run", side_effect=link))
                stack.enter_context(patch.object(runner.subprocess, "check_output", return_value="ext4\n"))
                stack.enter_context(patch.object(sys, "argv", argv))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                code = runner.main()
                self.traced = len(traced)
                if resume:
                    argv.append("--resume")
                    seen.clear()
                    code = runner.main()
                if rerun:
                    traced.clear()
                    code = runner.main()
                    self.traced = len(traced)
            report = json.loads(report_path.read_text())
            self.assertTrue(all("@rsp" in command for _, command in seen))
            return code, report, seen

    def test_full_suite_has_84_cells_and_balanced_modes(self):
        code, report, seen = self.run_matrix()
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"])
        self.assertTrue(report["all_wins"])
        self.assertEqual(len(report["cells"]), 84)
        self.assertEqual(report["expected_cells"], 84)
        self.assertEqual({w for w, _ in seen}, set(WORKLOADS))
        # A decisive case stops at the first look, after round 4.
        self.assertTrue(all(cell["early_stop_round"] == 4 for cell in report["cells"]))
        # Only a workload's first case warms up, with the traced provenance
        # link; every timed link goes through the runner, as do the A/A
        # control's links (three workloads, a warm-up each and 8 rounds).
        self.assertEqual(len(seen), 84 * 2 * 4 + 21 * 2 + AA_LINKS)
        self.assertEqual(len(report["aa_control"]), 3)
        self.assertEqual(report["family"]["wins"], 84)
        self.assertEqual(self.traced, 21 * 2)
        self.assertEqual(sum(s["round"] == -1 for c in report["cells"] for s in c["samples"]),
                         21 * 2)
        # The first reused case ends by relinking over poisoned outputs.
        self.assertEqual(len(report["stale_output_validation"]), 21 * 2)
        self.assertTrue(all(value["poisoned_reuse"] == "passed"
                            for value in report["stale_output_validation"].values()))
        # Identical bytes carry the first case's validation.
        self.assertEqual(sum("same_bytes_as" in cell["validation"]["bald"]
                             for cell in report["cells"]), 21 * 3)
        for workload in WORKLOADS:
            self.assertEqual(len([c for c in report["cells"] if c["key"].startswith(workload + ".")]), 4)
        # Bald runs as the linker each response file was captured for; the
        # rival runs as given.
        as_lld = {w for w, command in seen if Path(command[0]).name == "ld.lld"}
        self.assertEqual(as_lld, {w for w in WORKLOADS if w.startswith("chrome-")})
        for cell in report["cells"]:
            chrome = cell["key"].startswith("chrome-")
            bald, mold = cell["commands"]["bald"][0], cell["commands"]["mold"][0]
            if chrome:
                self.assertEqual(Path(bald).name, "ld.lld")
            else:
                self.assertEqual(bald, report["binaries"]["bald"]["path"])
            self.assertEqual(mold, sys.executable)
        flavors = report["linker_flavors"]
        self.assertEqual({w for w, v in flavors.items() if v["flavor"] == "ld.lld"},
                         {w for w in WORKLOADS if w.startswith("chrome-")})
        self.assertEqual(flavors["chrome-release-arm64"]["evidence"], ["--icf="])

    def test_captured_flavor_reads_ld_lld_only_options(self):
        from large_cpp_corpus import captured_flavor
        runner = load_runner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rsp = root / "rsp"
            rsp.write_text("-z now --gc-sections --undefined-version -mllvm -x a.o\n")
            self.assertEqual(captured_flavor(rsp), ("ld.lld", ["-mllvm"]))
            rsp.write_text("-plugin lto.so --push-state -z relro a.o\n")
            self.assertEqual(captured_flavor(rsp), ("ld", []))
            bald = root / "bin" / "bald"
            bald.parent.mkdir()
            bald.write_text("")
            (root / "bin" / "bald-dynamic").write_text("")
            self.assertEqual(runner.bald_as(bald, "ld", root / "as"), str(bald))
            link = Path(runner.bald_as(bald, "ld.lld", root / "as"))
            self.assertEqual(link, root / "as" / "ld.lld")
            self.assertEqual(link.resolve(), bald.resolve())
            self.assertEqual((root / "as" / "bald-dynamic").resolve(),
                             (root / "bin" / "bald-dynamic").resolve())
            # A second workload reuses the links.
            self.assertEqual(Path(runner.bald_as(bald, "ld.lld", root / "as")), link)

    def test_existing_output_cases_allow_and_record_atomic_replacement(self):
        code, report, _ = self.run_matrix(atomic_replacement=True)
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"])
        for cell in report["cells"]:
            expected = 4 if ".reuse." in cell["key"] else 0
            self.assertEqual(cell["inode_replacements"], {"bald": expected, "mold": expected})

    def test_resume_reads_saved_json_and_skips_completed_measurements(self):
        code, report, seen = self.run_matrix(resume=True)
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"])
        self.assertEqual(len(report["cells"]), 84)
        self.assertEqual(seen, [])

    def test_failure_is_reported_and_other_workloads_still_run(self):
        code, report, seen = self.run_matrix(failing=WORKLOADS[0])
        self.assertEqual(code, 2)
        self.assertFalse(report["complete"])
        self.assertFalse(report["all_wins"])
        self.assertIn("unsupported input", report["failures"][WORKLOADS[0]])
        self.assertEqual({w for w, _ in seen}, set(WORKLOADS[1:]))

    def test_inconclusive_cell_cannot_pass_win_gate(self):
        code, report, seen = self.run_matrix(ratio=(1.0, 0.9, 1.1))
        self.assertEqual(code, 2)
        self.assertTrue(report["complete"])
        self.assertFalse(report["all_wins"])
        # A close case runs every round.
        self.assertFalse(any("early_stop_round" in cell for cell in report["cells"]))
        self.assertEqual(len(seen), 84 * 2 * 12 + 21 * 2 + AA_LINKS)


    def test_rerun_of_the_same_binaries_reuses_their_setup_checks(self):
        code, report, _ = self.run_matrix(rerun=True)
        self.assertEqual(code, 0)
        # Setup is keyed by each binary's SHA-256: unchanged binaries, Bald
        # included, are not traced or poison-checked again.
        self.assertEqual(self.traced, 0)
        self.assertTrue(all(value.get("cached") for value in report["stale_output_validation"].values()))

    def test_persisted_digests_are_reused_only_for_unchanged_files(self):
        import bench_manifest

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.o"
            cache = Path(tmp) / "digests.json.gz"
            source.write_bytes(b"first")
            # The file was just written; treat its timestamps as settled.
            with patch.object(bench_manifest, "_RACY_WINDOW_NS", 0):
                first = bench_manifest.sha256(source)
            bench_manifest.save_digest_cache(cache)
            bench_manifest._FILE_DIGESTS.clear()
            bench_manifest.load_digest_cache(cache)
            with patch.object(bench_manifest.hashlib, "sha256", side_effect=AssertionError):
                self.assertEqual(bench_manifest.sha256(source), first)
            source.write_bytes(b"second")
            self.assertNotEqual(bench_manifest.sha256(source), first)

    def test_same_size_rewrites_within_a_clock_tick_are_rehashed(self):
        import bench_manifest

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.o"
            source.write_bytes(b"first")
            first = bench_manifest.sha256(source)
            # Same size, and likely the same coarse mtime and ctime.
            source.write_bytes(b"third")
            self.assertNotEqual(bench_manifest.sha256(source), first)


if __name__ == "__main__":
    unittest.main()
