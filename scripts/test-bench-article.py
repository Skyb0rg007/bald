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
        for arm in ("base", "candidate"):
            (root / arm).write_bytes(arm.encode())
        names = ["alpha\nline", "nonascii_\u2603", "byte_\udcff"]
        names += ["export_" + str(i) + "x" * 1024 for i in range(1000)]
        reference = json.dumps(names, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        assert article.export_receipt(names)["sha256"] == hashlib.sha256(reference).hexdigest()

        def run(command, **_kwargs):
            output = Path(command[command.index("-o") + 1])
            output.write_bytes(b"deterministic mock image")
            return 1.0, 0, True, ""

        def exercise(destination, candidate_names):
            argv = ["bench-article.py", "--control", str(root / "base"),
                    "--candidate", str(root / "candidate"), "--name", "test",
                    "--rounds", "3", "--workloads", "fixture", "--modes", "fresh",
                    "--allow-layout-change", "--input-root", str(root),
                    "--output-dir", str(destination)]
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(article, "assert_no_compilers"),
                mock.patch.object(article, "captured_flavor", return_value=("ld", [])),
                mock.patch.object(article.subprocess, "check_output", return_value="ext4\n"),
                mock.patch.object(article, "run", side_effect=run),
                mock.patch.object(article, "dynamic_exports", side_effect=[set(names), set(candidate_names)]),
                mock.patch.object(article, "runtime_environment", return_value={}),
                mock.patch.object(article, "smoke", return_value={"status": "passed"}),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                article.main()

        exercise(root / "equal", names)
        report_path = root / "equal/test.json"
        report = json.loads(report_path.read_text())
        assert report["complete"]
        cell = report["cells"][0]
        assert len(cell["samples"]) == 8  # Two warmups and three pairs.
        validation = cell["validation"]
        assert validation["base"]["exports"] == validation["candidate"]["exports"]
        assert validation["base"]["exports"]["count"] == len(names)
        assert validation["candidate"]["runtime"]["status"] == "passed"
        assert report_path.stat().st_size < 10_000

        changed = names.copy()
        changed[-1] += "changed"
        try:
            exercise(root / "mismatch", changed)
        except AssertionError as error:
            assert "export mismatch" in str(error), error
        else:
            raise AssertionError("an export mismatch was accepted")
    print("bench-article: exact export checks and compact reports OK")


if __name__ == "__main__":
    main()
