#!/usr/bin/env python3
"""Check profile storage without changing or retraining production counters."""
import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('storage', Path(__file__).with_name('pgo-storage.py'))
storage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(storage)


class StorageTests(unittest.TestCase):
    def test_exact_deterministic_round_trip_and_cache_refresh(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, archive, cached = (root / name for name in ('raw', 'raw.gz', 'cached'))
            data = bytes(range(256)) * 1000
            raw.write_bytes(data)
            storage.pack(raw, archive)
            first = archive.read_bytes()
            storage.pack(raw, archive)
            self.assertEqual(archive.read_bytes(), first)
            storage.unpack(archive, cached)
            self.assertEqual(cached.read_bytes(), data)
            before = cached.stat().st_mtime_ns
            storage.unpack(archive, cached)
            self.assertEqual(cached.stat().st_mtime_ns, before)
            cached.write_bytes(b'stale checkout cache')
            storage.unpack(archive, cached)
            self.assertEqual(cached.read_bytes(), data)
            raw.write_bytes(b'newly trained counters')
            storage.pack(raw, archive)
            storage.unpack(archive, cached)
            self.assertEqual(cached.read_bytes(), raw.read_bytes())

    def test_bad_or_missing_archive_preserves_existing_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, archive = root / 'raw', root / 'raw.gz'
            raw.write_bytes(b'previous good counters')
            with self.assertRaises(FileNotFoundError):
                storage.unpack(archive, raw)
            storage.pack(raw, archive)
            archive.write_bytes(archive.read_bytes()[:-4])
            with self.assertRaises(EOFError):
                storage.unpack(archive, raw)
            self.assertEqual(raw.read_bytes(), b'previous good counters')
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['raw', 'raw.gz'])


    def test_training_excludes_compiler_profiles_and_installs_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / 'scripts'
            scripts.mkdir()
            (root / 'pgo').mkdir()
            fake_bin = root / 'bin'
            fake_bin.mkdir()
            host = 'x86_64-unknown-linux-gnu'
            sysroot = root / 'sysroot'
            tools = sysroot / 'lib' / 'rustlib' / host / 'bin'
            tools.mkdir(parents=True)
            actual = Path(__file__).parent
            for name in ('pgo-train.sh', 'pgo-profile-paths.sh', 'pgo-storage.py'):
                shutil.copy2(actual / name, scripts / name)

            def executable(path, text):
                path.write_text(text)
                path.chmod(0o755)

            executable(scripts / 'pgo-source-key.py', '#!/bin/sh\necho fixed-key\n')
            executable(fake_bin / 'rustc',
                       f'#!/bin/sh\ncase "$1" in --print) echo "{sysroot}";; *) echo "host: {host}";; esac\n')
            # Both compiler and linker emit profiles, with different contents.
            emitter = '#!/usr/bin/env python3\nimport os,pathlib\np=pathlib.Path(os.environ["LLVM_PROFILE_FILE"])\np.write_bytes(DATA)\n'
            executable(fake_bin / 'cargo', emitter.replace('DATA', "b'compiler-only'"))
            executable(fake_bin / 'training-link', emitter.replace('DATA', "b'linker-only'"))
            executable(tools / 'llvm-profdata',
                       '#!/usr/bin/env python3\nimport pathlib,sys\nassert sys.argv[1:3]==["merge","-o"]\ninputs=[pathlib.Path(p).read_bytes() for p in sys.argv[4:]]\nassert inputs==[b"linker-only"],inputs\npathlib.Path(sys.argv[3]).write_bytes(inputs[0])\n')
            env = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ['PATH'],
                       BALD_PGO_TMPDIR=str(root), LLVM_PROFILE_FILE=str(root / 'wrong.profraw'))
            subprocess.run(['sh', str(scripts / 'pgo-train.sh'), 'training-link'],
                           env=env, check=True, capture_output=True)
            raw = root / 'pgo' / f'bald.{host}.profdata'
            self.assertEqual(raw.read_bytes(), b'linker-only')
            raw.unlink()
            storage.unpack(Path(str(raw) + '.gz'), raw)
            self.assertEqual(raw.read_bytes(), b'linker-only')
            self.assertFalse((root / 'wrong.profraw').exists())


if __name__ == '__main__':
    unittest.main()
