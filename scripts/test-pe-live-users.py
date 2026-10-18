#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Targeted unchanged caller replay through repeated data moves and retirement."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script

pe = load_script('pe-emulate.py')
BINARY = str(Path(sys.argv.pop(1)).resolve())
CONTROL = str(Path(sys.argv.pop(1)).resolve())


class LiveUsers(unittest.TestCase):
    def exercise(self, count, archive, retire, debug=False):
        for target in ['i686', 'x86_64', 'aarch64']:
            with self.subTest(target=target, count=count, archive=archive, retire=retire), tempfile.TemporaryDirectory(prefix='bald-live-users-') as directory:
                d = Path(directory)
                (d/'scratch').mkdir()

                def run(args, fresh=False):
                    r = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'), capture_output=True, timeout=90)
                    self.assertEqual(r.returncode, 0, r.stderr.decode(errors='replace'))
                    return r.stderr.decode(errors='replace')

                def compile(name, code):
                    (d/(name+'.c')).write_text(code)
                    run(['clang', '-target', target+'-pc-windows-msvc', '-O0', *(['-g', '-gcodeview'] if debug else []), '-ffunction-sections', '-fdata-sections', '-c', name+'.c', '-o', name+'.obj'])

                compile('entry', ''.join(f'int user_{i}(void);\n' for i in range(count))+'int entry(void){return '+ '+'.join(f'user_{i}()' for i in range(count))+';}')

                def user(i, active=True):
                    if not active:
                        compile(f'user{i}', f'int user_{i}(void){{return 3;}}')
                        return
                    text = f'extern volatile int data[]; volatile int *pointer_{i}=data; int user_{i}(void){{return '
                    text += (f'*pointer_{i}' if i % 2 else 'data[0]') if active else '3'
                    compile(f'user{i}', text+';}')

                for i in range(count):
                    user(i)
                users = [f'user{i}.obj' for i in range(count)]
                if archive:
                    run(['llvm-ar', 'rcs', 'users.lib', *users])
                    users = ['users.lib']
                flags = ['--no-fork', '--threads=1', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', '/timestamp:0', 'entry.obj', 'data.obj', *users]
                if debug:flags+=['/debug:full','/pdb:out.pdb']
                for step in range(6):
                    compile('data', f'volatile int data[{1 if step == 0 else 1024+step*256}]={{{step+1}}};')
                    retired = count//2 if retire and step >= 2 else 0
                    if retire and step == 2:
                        for i in range(retired):
                            user(i, False)
                        if archive:
                            run(['llvm-ar', 'rcs', 'users.lib', *[f'user{i}.obj' for i in range(count)]])
                    log = run([BINARY, *flags, '/out:out.exe'])
                    if step:
                        self.assertIn('patch-link:', log, (step, log))
                    run([CONTROL, *flags, '/out:scratch/control.exe', *(['/pdb:scratch/control.pdb'] if debug else [])], True)
                    expected = 3*retired+(step+1)*(count-retired)
                    for relocated in [False, True]:
                        for path in [d/'out.exe', d/'scratch/control.exe']:
                            result = pe.run(path, relocate=relocated)
                            self.assertIsNone(result.fault, result)
                            self.assertEqual(result.exit_code, expected, result)
                    self.assertIn('null-link:', run([BINARY, *flags, '/out:out.exe']))

    def test_debug_modules(self):
        self.exercise(4, False, False, True)

    def test_inline_unchanged_users(self):
        self.exercise(4, False, False)

    def test_overflow_unchanged_users(self):
        self.exercise(24, False, False)

    def test_archive_users(self):
        self.exercise(24, True, False)

    def test_retired_users(self):
        self.exercise(24, False, True)

    def test_retired_archive_users(self):
        self.exercise(24, True, True)


if __name__ == '__main__':
    unittest.main()
