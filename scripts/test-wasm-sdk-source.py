#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Source extraction contracts for the pinned LLVM runtime builder."""
import io
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

builder = runpy.run_path(str(Path(__file__).with_name('build-wasm-llvm-sdk.py')))


class SourceExtraction(unittest.TestCase):
    def test_patch_ignores_enclosing_checkout_and_git_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            subprocess.run(['git', 'init', '--quiet', str(root)], check=True)
            patch = root/'reuse.patch'
            patch.write_text('--- /dev/null\n+++ b/llvm/added.txt\n@@ -0,0 +1 @@\n+added\n')
            with mock.patch.dict(os.environ, GIT_DIR=str(root/'.git'), GIT_WORK_TREE=str(root)):
                builder['extract_source'](self.archive(root, 'clang'), source, patch=patch)
            self.assertEqual((source/'llvm/added.txt').read_text(), 'added\n')
            self.assertFalse((root/'llvm').exists())

    def test_guid_reuse_patch_is_atomic_and_cannot_be_reused_as_pristine(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            patch = root/'reuse.patch'
            patch.write_text('--- /dev/null\n+++ b/llvm/added.txt\n@@ -0,0 +1 @@\n+added\n')
            archive = self.archive(root, 'clang')
            builder['extract_source'](archive, source, patch=patch)
            self.assertEqual((source/'llvm/added.txt').read_text(), 'added\n')
            self.assertEqual((source/'.bald-source-patch').read_text().strip(),
                             hashlib.sha256(patch.read_bytes()).hexdigest())
            builder['extract_source'](archive, source, patch=patch)
            with self.assertRaisesRegex(RuntimeError, 'source patch differs'):
                builder['extract_source'](archive, source)
            patch.write_text('not a patch\n')
            with self.assertRaisesRegex(RuntimeError, 'source patch differs'):
                builder['extract_source'](archive, source, patch=patch)
            unpublished = root/'failed-source'
            with self.assertRaises(subprocess.CalledProcessError):
                builder['extract_source'](archive, unpublished, patch=patch)
            self.assertFalse(unpublished.exists())
            self.assertEqual(list(root.glob('.llvm-source-*')), [])

    def test_default_guid_reuse_sdk_identity_rejects_a_changed_patch_or_toolchain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'source.tar.gz').write_bytes(b'checked source')
            (root/'source/llvm').mkdir(parents=True)
            (root/'source/llvm/LICENSE.TXT').write_text('LLVM license')
            (root/'install').mkdir()
            patch = root/'reuse.patch'; patch.write_text('patch identity')
            key = hashlib.sha256(patch.read_bytes()).hexdigest()
            (root/'source/.bald-source-patch').write_text(key+'\n')
            argv = ['build-sdk', '--directory', str(root)]
            toolchains = {name: (revision, hashlib.sha256(b'checked source').hexdigest())
                          for name, (revision, _) in builder['TOOLCHAINS'].items()}
            with mock.patch.dict(builder['main'].__globals__, TOOLCHAINS=toolchains, GUID_REUSE_PATCH=patch), \
                 mock.patch('sys.argv', argv), mock.patch('subprocess.run') as run:
                builder['main']()
                stamp = json.loads((root/'install/bald-sdk.json').read_text())
                self.assertEqual(stamp['source_patch_sha256'], key)
                run.reset_mock(); builder['main']()
                self.assertEqual(run.call_count, 1)
                recipe = root/'recipe.py'
                recipe.write_bytes(Path(builder['__file__']).read_bytes())
                with mock.patch.dict(builder['main'].__globals__, __file__=str(recipe)):
                    recipe.write_bytes(recipe.read_bytes()+b'\n# changed recipe\n')
                    with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                        builder['main']()
                (root/'install/bald-sdk.json').unlink()
                with mock.patch('subprocess.run', side_effect=subprocess.CalledProcessError(1, 'cmake')):
                    with self.assertRaises(subprocess.CalledProcessError):
                        builder['main']()
                self.assertFalse((root/'install/bald-sdk.json').exists())
                builder['main']()

                with mock.patch('sys.argv', [*argv, '--toolchain', 'wasi-sdk-33']):
                    with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                        builder['main']()
                patch.write_text('changed patch')
                with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                    builder['main']()

    def test_tarball_build_preserves_selected_producer_revision(self):
        for toolchain, (revision, _) in builder['TOOLCHAINS'].items():
            with self.subTest(toolchain=toolchain), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root/'source.tar.gz').write_bytes(b'checked source')
                source = root/'source/llvm'
                source.mkdir(parents=True)
                (source/'LICENSE.TXT').write_text('LLVM license')
                if toolchain == 'emscripten-4.0.14':
                    (source.parent/'.bald-source-patch').write_text(hashlib.sha256(builder['GUID_REUSE_PATCH'].read_bytes()).hexdigest()+'\n')
                (root/'install').mkdir()
                toolchains = {toolchain: (revision, hashlib.sha256(b'checked source').hexdigest())}
                with mock.patch.dict(builder['main'].__globals__, TOOLCHAINS=toolchains), \
                     mock.patch('sys.argv', ['build-sdk', '--directory', str(root), '--toolchain', toolchain]), \
                     mock.patch('subprocess.run') as run:
                    builder['main']()
                configure = run.call_args_list[0].args[0]
                self.assertIn('-DLLVM_APPEND_VC_REV=ON', configure)
                self.assertIn('-DLLVM_FORCE_VC_REVISION='+revision, configure)
                stamp = json.loads((root/'install/bald-sdk.json').read_text())
                self.assertEqual(stamp['revision'], revision)
                self.assertEqual(stamp['recipe_sha256'], hashlib.sha256(Path(builder['__file__']).read_bytes()).hexdigest())
                if toolchain == 'wasi-sdk-33':
                    self.assertIn('-DLLVM_VERSION_SUFFIX=-wasi-sdk', configure)
                    self.assertEqual(stamp['version_suffix'], '-wasi-sdk')
                else:
                    self.assertFalse(any(a.startswith('-DLLVM_VERSION_SUFFIX=') for a in configure))
                    self.assertIsNone(stamp['version_suffix'])
                self.assertEqual(stamp['host_lto'], 'off')
                self.assertIsNone(stamp['profile_sha256'])
                stamp['recipe_sha256'] = '0'*64
                (root/'install/bald-sdk.json').write_text(json.dumps(stamp))
                with mock.patch('sys.argv', ['build-sdk', '--directory', str(root), '--toolchain', toolchain]):
                    with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                        builder['main']()

    def test_host_optimization_flags_and_profile_identity(self):
        for instrumented in [False, True]:
            with self.subTest(instrumented=instrumented), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root/'source.tar.gz').write_bytes(b'checked source')
                (root/'source/llvm').mkdir(parents=True)
                (root/'source/llvm/LICENSE.TXT').write_text('LLVM license')
                (root/'source/.bald-source-patch').write_text(hashlib.sha256(builder['GUID_REUSE_PATCH'].read_bytes()).hexdigest()+'\n')
                (root/'install').mkdir()
                profile = root/'training.profdata'
                profile.write_bytes(b'merged profile')
                argv = ['build-sdk', '--directory', str(root), '--host-lto', 'thin', '--linker', 'ld.lld-18',
                        *(['--instrument'] if instrumented else ['--pgo-profile', str(profile)])]
                revision = builder['REVISION']
                toolchains = {'emscripten-4.0.14': (revision, hashlib.sha256(b'checked source').hexdigest())}
                with mock.patch.dict(builder['main'].__globals__, TOOLCHAINS=toolchains), \
                     mock.patch('sys.argv', argv), mock.patch('subprocess.run') as run:
                    builder['main']()
                    configure = run.call_args_list[0].args[0]
                    self.assertIn('-DLLVM_ENABLE_LTO=Thin', configure)
                    self.assertIn('-DLLVM_USE_LINKER=ld.lld-18', configure)
                    self.assertIn('-DLLVM_BUILD_INSTRUMENTED='+('IR' if instrumented else 'OFF'), configure)
                    self.assertIn('-DLLVM_PROFDATA_FILE='+('' if instrumented else str(profile.resolve())), configure)
                    stamp = json.loads((root/'install/bald-sdk.json').read_text())
                    self.assertEqual(stamp['instrumented'], instrumented)
                    self.assertEqual(stamp['profile_sha256'], None if instrumented else hashlib.sha256(profile.read_bytes()).hexdigest())
                    run.reset_mock()
                    builder['main']()
                    self.assertEqual(run.call_count, 1)  # Reuse only the matching installation.
                    if not instrumented:
                        profile.write_bytes(b'different profile')
                        with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                            builder['main']()
                    else:
                        with mock.patch('sys.argv', argv[:-1]):
                            with self.assertRaisesRegex(RuntimeError, 'SDK identity differs'):
                                builder['main']()

    def test_invalid_profile_options_fail_before_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            empty = root/'empty.profdata'; empty.touch()
            for options in [['--pgo-profile', str(root/'missing')], ['--pgo-profile', str(empty)],
                            ['--instrument', '--pgo-profile', str(empty)],
                            ['--thinlto-guid-reuse']]:
                with self.subTest(options=options), mock.patch('subprocess.run') as run, \
                     mock.patch('sys.argv', ['build-sdk', '--directory', str(root), *options]):
                    with self.assertRaises(SystemExit): builder['main']()
                    run.assert_not_called()

    def archive(self, root, unsafe_component, revision=None):
        archive = root/'source.tar'
        prefix = 'llvm-project-'+(revision or builder['REVISION'])
        with tarfile.open(archive, 'w') as tar:
            for component in ('llvm', 'cmake', 'third-party', 'clang'):
                info = tarfile.TarInfo(prefix+'/'+component+'/CMakeLists.txt')
                info.size = 4
                tar.addfile(info, io.BytesIO(b'test'))
            info = tarfile.TarInfo(prefix+'/'+unsafe_component+'/test/external')
            info.type = tarfile.SYMTYPE
            info.linkname = '/outside/source'
            tar.addfile(info)
        return archive

    def test_unneeded_clang_test_symlinks_are_excluded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            builder['extract_source'](self.archive(root, 'clang'), source)
            for component in ('llvm', 'cmake', 'third-party'):
                self.assertEqual((source/component/'CMakeLists.txt').read_bytes(), b'test')
            self.assertFalse((source/'clang').exists())

    def test_excluded_subtrees_are_not_extracted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            builder['extract_source'](self.archive(root, 'clang'), source, exclude=('cmake/',))
            self.assertTrue((source/'llvm/CMakeLists.txt').is_file())
            self.assertFalse((source/'cmake/CMakeLists.txt').exists())

    def test_wasi_sdk_revision_is_selected(self):
        revision, _ = builder['TOOLCHAINS']['wasi-sdk-33']
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            builder['extract_source'](self.archive(root, 'clang', revision), source, revision)
            self.assertEqual((source/'llvm/CMakeLists.txt').read_bytes(), b'test')
            self.assertFalse((source/'clang').exists())

    def test_unsafe_required_source_is_not_published(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'
            with self.assertRaises(tarfile.FilterError):
                builder['extract_source'](self.archive(root, 'llvm'), source)
            self.assertFalse(source.exists())
            self.assertEqual(list(root.glob('.llvm-source-*')), [])


if __name__ == '__main__': unittest.main()
