#!/usr/bin/env python3
"""Negative library/SDK probes must invalidate warm Mach-O links."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
BALD = str(Path(sys.argv.pop(1)).resolve())

class Searches(unittest.TestCase):
    def test_transitions(self):
        for arch in ['x86_64', 'arm64']:
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                def tool(args, cache='0', ok=True):
                    p = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=90)
                    if ok:
                        self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                    return p
                (d/'main.s').write_text('.data\n.globl _ref\n_ref: .quad _foo\n')
                tool(['clang', '-target', arch+'-apple-macos11', '-c', 'main.s', '-o', 'main.o'])
                for name in ['hi', 'lo', 'sdk/private']:
                    (d/name).mkdir(parents=True)
                def stub(path, install, reexport=None):
                    path.write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {install}\n'+
                        (f'reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ {reexport} ]\n' if reexport else f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\n')+'...\n')
                (d/'fresh').mkdir()
                base = [BALD, '--no-fork', '--threads=1', '--stats', '--incremental', '-arch', arch, '-dylib',
                        '-platform_version', 'macos', '13', '13', '-install_name', '/result', '-no_uuid', 'main.o']
                def compare(flags, success=True):
                    warm = tool([*base, *flags, '-o', 'out'], str(d/'cache'), success)
                    fresh = tool([*base, *flags, '-o', 'fresh/out'], ok=success)
                    self.assertEqual(warm.returncode == 0, fresh.returncode == 0)
                    if success:
                        self.assertEqual((d/'out').read_bytes(), (d/'fresh/out').read_bytes())
                    log = warm.stderr.decode(errors='replace')
                    print(arch, flags, 'success' if success else 'refusal', log.strip())
                    return log
                stub(d/'lo/libfoo.tbd', '/low')
                flags = ['-Lhi', '-Llo', '-lfoo']
                compare(flags)
                self.assertIn('null-link:', compare(flags))
                stub(d/'hi/libfoo.tbd', '/high')
                self.assertNotIn('null-link:', compare(flags))
                self.assertIn('null-link:', compare(flags))
                (d/'hi/libfoo.tbd').unlink()
                compare(flags)
                # A directory is a negative is_file probe. Replacing it must retry.
                (d/'hi/libfoo.tbd').mkdir()
                compare(flags, False)
                (d/'hi/libfoo.tbd').rmdir()
                stub(d/'hi/libfoo.tbd', '/replacement')
                compare(flags)
                (d/'hi/libfoo.tbd').unlink()
                (d/'hi/libfoo.tbd').symlink_to('../lo/libfoo.tbd')
                compare(flags)
                stub(d/'alternate', '/alternate')
                (d/'hi/libfoo.tbd').unlink()
                (d/'hi/libfoo.tbd').symlink_to('../alternate')
                compare(flags)
                (d/'alternate').unlink()
                compare(flags)
                (d/'lo/libfoo.tbd').unlink()
                compare(flags, False)
                stub(d/'lo/libfoo.tbd', '/restored')
                compare(flags)
                # Re-export lookup probes an absent SDK stub before an override.
                stub(d/'parent.tbd', '/parent', '/private/child.dylib')
                stub(d/'child.tbd', '/other')
                (d/'child.tbd').write_text((d/'child.tbd').read_text().replace('    symbols:', '    weak-symbols:'))
                flags = ['-syslibroot', str(d/'sdk'), 'parent.tbd', 'child.tbd']
                compare(flags)
                self.assertIn('null-link:', compare(flags))
                stub(d/'sdk/private/child.tbd', '/private/child.dylib')
                self.assertNotIn('null-link:', compare(flags))
                compare(flags)
                shutil.rmtree(d/'sdk/private')
                (d/'sdk/private').write_text('not a directory')
                compare(flags)
                (d/'sdk/private').unlink()
                (d/'sdk/private').mkdir()
                compare(flags)

if __name__ == '__main__': unittest.main()
