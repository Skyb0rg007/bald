#!/usr/bin/env python3
"""Guard scripts/reference_lld.py's path handling with a stand-in rust-lld."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from script_support import load_script


class ReferenceLldTests(unittest.TestCase):
    def setUp(self):
        self.module = load_script('reference_lld.py', 'reference_lld_under_test')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.lld = self.root / 'rust-lld'
        self.lld.write_text('#!/bin/sh\necho "LLD 23.1.0 (compatible with GNU linkers)"\n')
        self.lld.chmod(0o755)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)

    def test_a_relative_target_dir_yields_flavors_that_run_from_any_cwd(self):
        os.chdir(self.root)
        env = {'BALD_REFERENCE_LLD': str(self.lld), 'CARGO_TARGET_DIR': 'target'}
        with mock.patch.dict(os.environ, env):
            path = self.module.reference_lld('ld.lld')
        self.assertTrue(os.path.isabs(path), path)
        elsewhere = self.root / 'elsewhere'
        elsewhere.mkdir()
        result = subprocess.run([path, '--version'], cwd=elsewhere, capture_output=True, text=True)
        self.assertTrue(result.stdout.startswith('LLD 23'), result)


if __name__ == '__main__':
    unittest.main()
