#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Input corruption must not turn a partial or changed corpus into a valid run."""

import os
import contextlib
import hashlib
import io
import shutil
import sys
import tarfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import large_cpp_corpus as corpus
import bench_host
import bench_manifest
from script_support import load_script


class CorpusIntegrityTests(unittest.TestCase):
    def test_effective_icf_requirement_respects_option_order_and_quoting(self):
        with tempfile.TemporaryDirectory() as temporary:
            response = Path(temporary) / "rsp"
            for text, required in [
                ("--icf=all", True), ("--icf all", True),
                ("--icf=all --icf=none", False), ("--icf=none --icf=all", True),
                ("'path with --icf=all'", False), ("-Map=contains--icf=all", False),
            ]:
                response.write_text(text)
                self.assertEqual(corpus.captured_requires_icf(response), required, text)

    def test_one_workload_verification_keeps_full_pinned_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in corpus.WORKLOADS:
                (root / name).mkdir()
                (root / name / "rsp").write_bytes(b"input.o\n")
                (root / name / "input.o").write_bytes(b"original")
            corpus.save_inventory(root)
            pinned = root / "pinned.gz"
            pinned.write_bytes((root / corpus.inventory_name("article")).read_bytes())
            selected = [corpus.WORKLOADS[0]]
            for name in corpus.WORKLOADS[1:]:
                shutil.rmtree(root / name)
            with patch.object(corpus, "PINNED_MANIFEST", pinned):
                corpus.verify_inventory(root, workloads=selected)
                with self.assertRaisesRegex(RuntimeError, "missing required"):
                    corpus.verify_inventory(root)
                extra = root / selected[0] / "extra.o"
                extra.write_bytes(b"unlisted")
                with self.assertRaisesRegex(RuntimeError, "inputs changed"):
                    corpus.verify_inventory(root, workloads=selected)
                extra.unlink()
                (root / selected[0] / "input.o").write_bytes(b"modified")
                with self.assertRaisesRegex(RuntimeError, "inputs changed"):
                    corpus.verify_inventory(root, workloads=selected)
                with self.assertRaisesRegex(ValueError, "known workloads"):
                    corpus.verify_inventory(root, workloads=["not-in-suite"])

    @unittest.skipUnless(Path("/dev/shm").is_dir(), "requires Linux shared memory")
    def test_trace_keeps_regular_shared_memory_inputs(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
            source = Path(tmp) / "input.o"
            source.write_bytes(b"object")
            trace = Path(tmp) / "trace"
            trace.write_text("\n".join(
                f'openat(AT_FDCWD, "{path}", O_RDONLY) = 3<{path}>'
                for path in (source, "/dev/null", "/proc/self/maps", "/sys/kernel/uevent_seqnum")
            ))
            self.assertEqual(bench_manifest.parse_strace_inputs(trace), [source])
            self.assertEqual(bench_manifest.parse_strace_inputs(trace, [source]), [])

    def test_combined_win_gate_rejects_errors_ties_and_missing_results(self):
        module = load_script("bench-corpus.py", "combined_corpus")
        win = {"errors": [], "paired_b_over_a_ci95": [1.01, 1.05]}
        self.assertTrue(module.captured_all_wins([win]))
        for rows in ([], [{}], [dict(win, errors=["failed"])],
                     [win, {"paired_b_over_a_ci95": [0.99, 1.1]}]):
            self.assertFalse(module.captured_all_wins(rows))

    def test_changed_bytes_and_rewritten_manifest_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in corpus.WORKLOADS:
                (root / name).mkdir()
                (root / name / "rsp").write_bytes(b"input.o\n")
                (root / name / "input.o").write_bytes(b"original")
            corpus.save_inventory(root)
            pinned = root / "pinned.gz"
            pinned.write_bytes((root / corpus.inventory_name("article")).read_bytes())
            with patch.object(corpus, "PINNED_MANIFEST", pinned):
                corpus.verify_inventory(root)
                changed = root / corpus.WORKLOADS[0] / "input.o"
                stat = changed.stat()
                changed.write_bytes(b"modified")
                os.utime(changed, ns=(stat.st_atime_ns, stat.st_mtime_ns))
                with self.assertRaisesRegex(RuntimeError, "inputs changed"):
                    corpus.verify_inventory(root)
                corpus.save_inventory(root)
                with self.assertRaisesRegex(RuntimeError, "pinned corpus"):
                    corpus.verify_inventory(root)

    def test_reused_output_validation_detects_stale_bytes(self):
        from large_cpp_validate import validate_reused_bytes
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "output"
            output.write_bytes(b"fresh bytes and padding\0\0")
            restore = [sys.executable, "-c", "from pathlib import Path; Path('output').write_bytes(b'fresh bytes and padding\\0\\0')"]
            self.assertEqual(validate_reused_bytes(restore, root, output, os.environ)["poisoned_reuse"], "passed")
            with self.assertRaisesRegex(RuntimeError, "stale bytes"):
                validate_reused_bytes([sys.executable, "-c", "pass"], root, output, os.environ)

    def test_preparer_extracts_only_pinned_workloads_and_rejects_bad_archive(self):
        for suite in corpus.SUITES:
            with self.subTest(suite=suite):
                self.check_preparer(suite)

    def check_preparer(self, suite):
        prepare = load_script("prepare-large-cpp-corpus.py", "prepare_large_cpp")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            for name in (*corpus.SUITES[suite], "unrelated"):
                (source / name).mkdir(parents=True)
                (source / name / "rsp").write_bytes(b"input.o\n")
                (source / name / "input.o").write_bytes(name.encode())
            archive = root / "bench.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(source, arcname="bench")
            identity = dict(
                ARCHIVE_MD5=hashlib.md5(archive.read_bytes()).hexdigest(),
                ARCHIVE_BYTES=archive.stat().st_size,
            )
            pinned = root / "pinned.gz"
            destination = root / "prepared"
            with (
                patch.multiple(corpus, **identity),
                patch.multiple(prepare, **identity),
                patch.object(corpus, "MOLD_MANIFEST" if suite == "mold-readme" else "PINNED_MANIFEST", pinned),
                patch.object(
                    sys,
                    "argv",
                    [
                        "prepare",
                        "--suite", suite,
                        "--archive",
                        str(archive),
                        "--destination",
                        str(destination),
                    ],
                ),
            ):
                corpus.save_inventory(source, suite)
                pinned.write_bytes((source / corpus.inventory_name(suite)).read_bytes())
                with contextlib.redirect_stdout(io.StringIO()):
                    prepare.main()
                self.assertEqual(
                    corpus.inventory(source, suite), corpus.inventory(destination / "bench", suite)
                )
                self.assertFalse((destination / "bench" / "unrelated").exists())
                archive.write_bytes(b"corrupted")
                with self.assertRaisesRegex(RuntimeError, "checksum"):
                    prepare.main()

    def test_competing_build_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            process = root / "123"
            process.mkdir()
            (process / "comm").write_text("cargo\n")
            # A running process; the check skips exited (Z/X) ones.
            (process / "stat").write_text("123 (cargo) R 1 123 123\n")
            with patch.object(bench_host, "Path", return_value=root):
                with self.assertRaisesRegex(RuntimeError, "compiler interference"):
                    bench_host.assert_no_compilers()
                (process / "comm").write_text("bald\n")
                bench_host.assert_no_compilers()

    def test_missing_workload_is_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "missing required"):
                corpus.inventory(Path(tmp))


if __name__ == "__main__":
    unittest.main()
