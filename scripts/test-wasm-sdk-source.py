#!/usr/bin/env python3
"""Source extraction contracts for the pinned LLVM runtime builder."""
import io
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

builder = runpy.run_path(str(Path(__file__).with_name('build-wasm-llvm-sdk.py')))


class SourceExtraction(unittest.TestCase):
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
