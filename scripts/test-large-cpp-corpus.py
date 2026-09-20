#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Input corruption must not turn a partial or changed corpus into a valid run."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import large_cpp_corpus as corpus


class CorpusIntegrityTests(unittest.TestCase):
    def test_changed_bytes_and_rewritten_manifest_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in corpus.WORKLOADS:
                (root / name).mkdir()
                (root / name / "rsp").write_bytes(b"input.o\n")
                (root / name / "input.o").write_bytes(b"original")
            corpus.save_inventory(root)
            pinned = root / "pinned.gz"
            pinned.write_bytes((root / "bald-corpus.json.gz").read_bytes())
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

    def test_missing_workload_is_not_silently_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "missing required"):
                corpus.inventory(Path(tmp))


if __name__ == "__main__":
    unittest.main()
