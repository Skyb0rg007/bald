#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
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

    def test_a_relative_override_is_under_the_workspace_root(self):
        # Deeper than the workspace root, so the path names nothing from here.
        cwd = self.root.joinpath(*self.module.ROOT.parts[1:], 'cwd')
        cwd.mkdir(parents=True)
        os.chdir(cwd)
        relative = os.path.relpath(self.lld, self.module.ROOT)
        with mock.patch.dict(os.environ, {'BALD_REFERENCE_LLD': relative}):
            self.assertEqual(self.module.rust_lld(), self.lld.resolve())

    def test_a_missing_rustc_is_a_clear_error(self):
        env = {'BALD_REFERENCE_LLD': '', 'RUSTC': str(self.root / 'no-rustc')}
        with mock.patch.dict(os.environ, env):
            with self.assertRaises(SystemExit) as raised:
                self.module.rust_lld()
        self.assertIn('BALD_REFERENCE_LLD', str(raised.exception))


if __name__ == '__main__':
    unittest.main()
