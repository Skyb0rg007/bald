#!/usr/bin/env python3
"""Regression checks for the fast application's build/input cache and retention."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('iteration', Path(__file__).with_name('bench-iterate-windows-apps.py'))
iteration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iteration)
common = iteration.common


class IterationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_input_cache_verifies_first_use_and_metadata_changes(self):
        source = self.root / 'input.obj'
        source.write_bytes(b'original')
        inputs = [common.record(source)]
        manifest = {'schema': common.SCHEMA, 'prepared': True, 'inputs': inputs,
                    'input_content_sha256': common.content_identity(inputs)}
        state = self.root / 'inputs.json'
        with patch.object(common, 'verify_inputs', wraps=common.verify_inputs) as verify:
            self.assertEqual(iteration.check_inputs(manifest, state)[0]['mode'], 'full-content')
            self.assertEqual(iteration.check_inputs(manifest, state)[0]['mode'], 'metadata-cache')
            self.assertEqual(verify.call_count, 1)
            iteration.check_inputs(manifest, state, fresh=True)
            self.assertEqual(verify.call_count, 2)
            source.write_bytes(b'changed input bytes')
            with self.assertRaisesRegex(ValueError, 'Captured input changed'):
                iteration.check_inputs(manifest, state)
            with self.assertRaises(ValueError):
                iteration.check_inputs(manifest, state)

    def test_changed_manifest_and_racing_inputs_cannot_populate_cache(self):
        source = self.root / 'input.obj'
        source.write_bytes(b'original')
        inputs = [common.record(source)]
        manifest = {'schema': common.SCHEMA, 'prepared': True, 'inputs': inputs,
                    'input_content_sha256': common.content_identity(inputs)}
        state = self.root / 'inputs.json'
        with patch.object(common, 'verify_inputs', side_effect=lambda _: source.write_bytes(b'changed input bytes')):
            with self.assertRaisesRegex(ValueError, 'changed during verification'):
                iteration.check_inputs(manifest, state)
        self.assertFalse(state.exists())
        source.write_bytes(b'original')
        iteration.check_inputs(manifest, state)
        manifest['prepared'] = False
        with self.assertRaisesRegex(ValueError, 'preparation'):
            iteration.check_inputs(manifest, state)

    def test_source_cache_tracks_old_mtimes_new_deleted_and_patched_sources(self):
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        path = self.root / 'crates' / 'driver' / 'lib.rs'
        path.parent.mkdir(parents=True)
        path.write_text('before')
        before = iteration.source_inventory(self.root)
        stat = path.stat()
        path.write_text('after!')
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        after = iteration.source_inventory(self.root)
        packages = [{'name': 'driver', 'source': None, 'manifest_path': str(path.parent / 'Cargo.toml')},
                    {'name': 'patch', 'source': None, 'manifest_path': str(self.root / 'third-party/patch/Cargo.toml')}]
        self.assertEqual(iteration.affected_packages(before, after, packages, self.root), ['driver'])
        subprocess.run(['git', '-C', str(self.root), 'add', 'crates'], check=True)
        path.unlink()
        deleted = iteration.source_inventory(self.root)
        self.assertIsNone(deleted['crates/driver/lib.rs'])
        self.assertEqual(iteration.affected_packages(after, deleted, packages, self.root), ['driver'])
        new = self.root / 'third-party/patch/lib.rs'
        new.parent.mkdir(parents=True)
        new.write_text('patched dependency')
        self.assertEqual(iteration.affected_packages(deleted, iteration.source_inventory(self.root), packages, self.root), ['patch'])
        self.assertEqual(iteration.affected_packages({}, {'Cargo.lock': 'changed'}, packages, self.root), ['driver', 'patch'])

    def output(self):
        executable = self.root / 'app.exe'
        executable.write_bytes(b'executable')
        Path(str(executable) + '.pdb').write_bytes(b'debug')
        artifacts = common.output_artifacts(executable)
        sample = {'exit_code': 0, 'artifacts': artifacts,
                  'validation': {'passed': True, 'debug': {'passed': True},
                                 'runtime': [{'exit_code': 0}], 'artifacts': artifacts}}
        report = {'samples': [sample]}
        return executable, sample, report

    def test_reclamation_requires_proof_and_independent_hash(self):
        executable, sample, report = self.output()
        path = self.root / 'iteration.json'
        sample['validation']['debug']['passed'] = False
        with self.assertRaisesRegex(ValueError, 'unvalidated'):
            iteration.reclaim(sample, executable, path, report)
        self.assertTrue(executable.exists())
        sample['validation']['debug']['passed'] = True
        Path(str(executable) + '.pdb').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'changed before reclamation'):
            iteration.reclaim(sample, executable, path, report)
        self.assertTrue(executable.exists())

    def test_successful_reclamation_keeps_audit_and_unrelated_files(self):
        executable, sample, report = self.output()
        unrelated = self.root / 'scored.exe'
        unrelated.write_bytes(b'keep')
        path = self.root / 'iteration.json'
        iteration.reclaim(sample, executable, path, report)
        self.assertFalse(executable.exists())
        self.assertFalse(Path(str(executable) + '.pdb').exists())
        self.assertTrue(unrelated.exists())
        audit = iteration.read_state(path)['samples'][0]['reclamation']
        self.assertEqual(audit['independently_verified'], sample['artifacts'])
        self.assertEqual(len(audit['removed']), 2)

    def test_failed_build_invalidates_previous_success_state(self):
        state = self.root / 'state'
        state_path = state / 'build/iteration-state.json'
        directory = self.root / 'run'
        directory.mkdir()
        common.save(state_path, {'sources': {'crates/lib.rs': 'old'}, 'configuration': 'old'})
        outputs = ['rustc version', b'{"packages": []}', b'patch', b'']
        with patch.object(iteration, 'source_inventory', return_value={'crates/lib.rs': 'new'}), \
                patch.object(subprocess, 'check_output', side_effect=outputs), \
                patch.object(subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'cargo')):
            with self.assertRaises(subprocess.CalledProcessError):
                iteration.build(self.root, state, directory, {})
        self.assertFalse(state_path.exists())


if __name__ == '__main__':
    unittest.main()
