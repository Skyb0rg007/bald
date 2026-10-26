#!/usr/bin/env python3
"""Keep export validation exact while bounding retained development reports."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from unittest import mock

from script_support import load_script


def main():
    article = load_script("bench-article.py", "bench_article_test")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "fixture").mkdir()
        for arm in ("base", "candidate", "reference"):
            (root / arm).write_bytes(arm.encode())
        reference_driver = root / "ld.lld"
        reference_driver.symlink_to(root / "reference")
        names = ["alpha\nline", "nonascii_\u2603", "byte_\udcff"]
        names += ["export_" + str(i) + "x" * 1024 for i in range(1000)]
        reference = json.dumps(names, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        assert article.export_receipt(names)["sha256"] == hashlib.sha256(reference).hexdigest()

        calls = []

        def run(command, **_kwargs):
            calls.append(command)
            output = Path(command[command.index("-o") + 1])
            output.write_bytes(b"deterministic mock image")
            return 1.0, 0, True, ""

        def exercise(destination, candidate_names, *, reference_names=None, base_names=None, identities=None, space_check=None,
                     host_check=None, mode="fresh", control_linker="bald", runner=run, response="", unsupported_icf=()):
            (root / "fixture/rsp").write_text(response)
            argv = ["bench-article.py", "--control", str(root / "base"),
                    "--candidate", str(root / "candidate"), "--name", "test",
                    "--rounds", "3", "--workloads", "fixture", "--modes", mode,
                    "--control-linker", control_linker,
                    "--allow-layout-change", "--input-root", str(root),
                    "--output-dir", str(destination)]
            export_sets = [set(names if base_names is None else base_names), set(candidate_names)]
            if reference_names is not None:
                argv += ["--reference", str(reference_driver)]
                export_sets.insert(0, set(reference_names))
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(article, "assert_no_compilers"),
                mock.patch.object(article, "assert_quiet_host", side_effect=host_check or (lambda: 0.25)),
                mock.patch.object(article, "assert_output_space", side_effect=space_check or (lambda *_args, **_kwargs: {})),
                mock.patch.object(article, "captured_flavor", return_value=("ld", [])),
                mock.patch.object(article, "validate_icf_support", side_effect=lambda binary, _env: {
                    "status": "unsupported" if binary.name in unsupported_icf else "passed"}),
                mock.patch.object(article.subprocess, "check_output", return_value="ext4\n"),
                mock.patch.object(article.subprocess, "run", side_effect=run),
                mock.patch.object(article, "run", side_effect=runner),
                mock.patch.object(article, "dynamic_exports", side_effect=export_sets),
                mock.patch.object(article, "elf_identity", return_value={"class": 2, "type": 3, "machine": 62}, side_effect=identities),
                mock.patch.object(article, "runtime_environment", return_value={}),
                mock.patch.object(article, "smoke", return_value={"status": "passed"}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                article.main()

        exercise(root / "equal", names)
        report_path = root / "equal/test.json"
        report = json.loads(report_path.read_text())
        assert report["complete"]
        assert report["configuration"]["gc_sections_default"] is False
        cell = report["cells"][0]
        assert len(cell["samples"]) == 8  # Two warmups and three pairs.
        assert all(s["busy_cores_before"] == 0.25 for s in cell["samples"])
        validation = cell["validation"]
        assert validation["base"]["exports"] == validation["candidate"]["exports"]
        assert validation["base"]["exports"]["count"] == len(names)
        assert validation["candidate"]["runtime"]["status"] == "passed"
        assert cell["output_bytes"] == {"base": 24, "candidate": 24}
        assert report_path.stat().st_size < 10_000

        changed = names.copy()
        changed[-1] += "changed"
        try:
            exercise(root / "mismatch", changed)
        except AssertionError as error:
            assert "export mismatch" in str(error), error
        else:
            raise AssertionError("an export mismatch was accepted")

        required = names[:3]
        exercise(root / "reference-extra", names, reference_names=required,
                 base_names=names + ["extra_version_node"])
        report = json.loads((root / "reference-extra/test.json").read_text())
        cell = report["cells"][0]
        assert calls[-9][0] == str(reference_driver)  # Preserve argv[0] driver dispatch.
        assert len(cell["samples"]) == 8
        assert cell["reference_validation"]["required_exports"]["count"] == len(required)
        assert all(not value["missing_required_exports"] for value in cell["validation"].values())
        assert cell["validation"]["base"]["exports"] != cell["validation"]["candidate"]["exports"]
        exercise(root / "wild-policy", names, reference_names=required, control_linker="wild")
        exercise(root / "icf-supported", names, response="--icf=all")
        admitted_icf = json.loads((root / "icf-supported/test.json").read_text())
        assert admitted_icf["complete"] and len(admitted_icf["cells"][0]["samples"]) == 8
        for options in ["--icf=all", "--icf=none --icf=all", "--icf all"]:
            calls_before = len(calls)
            destination = root / ("icf-blocked-" + str(calls_before))
            try:
                exercise(destination, names, response=options, unsupported_icf=("base",))
            except RuntimeError as error:
                assert "--icf=all unsupported by base" in str(error), error
            else:
                raise AssertionError("a linker ignoring required ICF was admitted")
            refused = json.loads((destination / "test.json").read_text())
            assert not refused["complete"] and refused["cells"] == []
            assert refused["ineligible_workload"]["unsupported_features"] == {"base": ["--icf=all"]}
            assert len(calls) == calls_before  # No workload, reference, warmup or scored links.
        exercise(root / "icf-disabled-last", names, response="--icf=all --icf=none",
                 unsupported_icf=("base", "candidate"))
        for binary, role in [("candidate", "candidate"), ("ld.lld", "reference")]:
            calls_before = len(calls)
            try:
                exercise(root / ("icf-blocked-" + role), names, reference_names=required,
                         response="--icf=all", unsupported_icf=(binary,))
            except RuntimeError as error:
                assert "unsupported by " + role in str(error), error
            else:
                raise AssertionError("required ICF was not checked for " + role)
            assert len(calls) == calls_before
        exercise(root / "icf-option-in-path", names, response="'-Map=contains--icf=all'",
                 unsupported_icf=("base", "candidate"))
        calls_before = len(calls)
        try:
            exercise(root / "reference-missing", required[:-1], reference_names=required)
        except AssertionError as error:
            assert "required reference exports missing" in str(error), error
        else:
            raise AssertionError("a missing reference-required export was accepted")
        assert len(calls) - calls_before == 3  # Reference plus two warmups; no timed links.
        calls_before = len(calls)

        def low_space(_path, *, pending_bytes=0):
            if pending_bytes:
                raise RuntimeError("pending output would consume the reserve")
            return {}

        try:
            exercise(root / "output-reserve", names, reference_names=required, space_check=low_space)
        except RuntimeError as error:
            assert "pending output" in str(error), error
        else:
            raise AssertionError("the known output size was not reserved")
        assert len(calls) - calls_before == 1  # Untimed reference only; no warmups or samples.
        try:
            exercise(root / "wrong-identity", names, reference_names=required,
                     identities=[{"class": 2, "type": 3, "machine": 62},
                                 {"class": 1, "type": 3, "machine": 62}])
        except AssertionError as error:
            assert "ELF identity mismatch" in str(error), error
        else:
            raise AssertionError("a mismatched ELF identity was accepted")

        def replacing_runner(arm):
            def replace(command, **kwargs):
                output = Path(command[command.index("-o") + 1])
                if output.stem == arm and output.exists():
                    # Allocate while the old inode still exists, so replacement
                    # cannot accidentally recycle the same inode number.
                    replacement = output.with_suffix(".replacement")
                    replacement.write_bytes(b"replacement")
                    replacement.replace(output)
                return run(command, **kwargs)
            return replace

        exercise(root / "rival-reuse", names, mode="reuse", control_linker="mold",
                 runner=replacing_runner("base"))
        report = json.loads((root / "rival-reuse/test.json").read_text())
        cell = report["cells"][0]
        assert report["complete"] and "incomplete_cell" not in report
        assert cell["inode_replacements"] == {"base": 3, "candidate": 0}
        assert cell["inode_retention_required"] == ["candidate"]
        assert not cell["reuse_inode_check"]  # All-arm retention is not claimed.
        assert all(s["output_existed_before"] == (s["round"] >= 0) for s in cell["samples"])
        assert len(report["harness_sha256"]) == 64

        for name, control_linker, arm in [("source-replacement", "bald", "base"),
                                          ("bald-replacement", "mold", "candidate")]:
            try:
                exercise(root / name, names, mode="reuse", control_linker=control_linker,
                         runner=replacing_runner(arm))
            except AssertionError as error:
                assert "output inode was not reused" in str(error), error
            else:
                raise AssertionError("Bald unexpectedly replaced a reused output")
            failed = json.loads((root / name / "test.json").read_text())
            assert not failed["complete"] and failed["cells"] == []
            pending = failed["incomplete_cell"]
            assert pending["validation_pending"] and len(pending["samples"]) >= 3
            assert pending["samples"][-1]["arm"] == arm
            assert pending["samples"][-1]["round"] == 0
            assert pending["last_link"]["output_identity"] != pending["previous_identities"][arm]
            assert "base_over_candidate" not in pending

        def changing_rival(command, **kwargs):
            output = Path(command[command.index("-o") + 1])
            existed = output.exists()
            result = replacing_runner("base")(command, **kwargs)
            if output.stem == "base" and existed:
                output.write_bytes(b"different rival image")
            return result

        try:
            exercise(root / "changing-rival", names, mode="reuse", control_linker="mold",
                     runner=changing_rival)
        except AssertionError as error:
            assert "nondeterministic output" in str(error), error
        else:
            raise AssertionError("rival replacement bypassed full-image determinism")
        failed = json.loads((root / "changing-rival/test.json").read_text())
        assert not failed["complete"] and not failed["cells"]

        before_busy = len(calls)
        try:
            exercise(root / "busy-host", names,
                     host_check=lambda: (_ for _ in ()).throw(RuntimeError("host remained busy")))
        except RuntimeError as error:
            assert "host remained busy" in str(error)
        else:
            raise AssertionError("busy host was scored")
        assert all("reference" in c[c.index("-o") + 1] for c in calls[before_busy:]), calls[before_busy:]

        def failed_link(command, **kwargs):
            run(command, **kwargs)
            return 7.0, 1, False, "expected link failure"

        try:
            exercise(root / "link-failure", names, runner=failed_link)
        except AssertionError as error:
            assert "expected link failure" in str(error), error
        else:
            raise AssertionError("a failed linker was accepted")
        failed = json.loads((root / "link-failure/test.json").read_text())
        assert not failed["complete"] and not failed["cells"]
        assert failed["incomplete_cell"]["samples"] == [
            {"arm": "base", "round": -1, "ms": 7.0, "output_existed_before": False, "busy_cores_before": 0.25}]
        assert failed["incomplete_cell"]["last_link"]["exit_code"] == 1
        assert all(command[1:3] == ["--no-gc-sections", "@rsp"] for command in calls)
    print("bench-article: matched GC defaults, ICF admission, exact exports and compact reports OK")


if __name__ == "__main__":
    main()
