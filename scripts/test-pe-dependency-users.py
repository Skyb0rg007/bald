#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""High-fanout data moves after simultaneous and previously retired users."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script
pe = load_script('pe-emulate.py')
BINARY = str(Path(sys.argv.pop(1)).resolve())

class Users(unittest.TestCase):
    def test_many_original_users_can_be_replaced_or_retired(self):
        for target in ['i686', 'x86_64', 'aarch64']:
            for retire_first in [False, True]:
                with self.subTest(target=target, retire_first=retire_first), tempfile.TemporaryDirectory(prefix='bald-pe-users-') as directory:
                    d = Path(directory)
                    (d/'scratch').mkdir()
                    def run(args, fresh=False):
                        r = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'), capture_output=True, timeout=90)
                        self.assertEqual(r.returncode, 0, r.stderr.decode(errors='replace'))
                        return r.stderr.decode(errors='replace')
                    def compile(name, code):
                        (d/(name+'.c')).write_text(code)
                        run(['clang', '-target', target+'-pc-windows-msvc', '-O0', '-ffunction-sections', '-fdata-sections', '-c', name+'.c', '-o', name+'.obj'])
                    compile('entry', ''.join(f'int user_{i}(void);\n' for i in range(24))+'int entry(void){return '+ '+'.join(f'user_{i}()' for i in range(24))+';}')
                    def data(step):
                        compile('data', f'volatile int data[{1 if step==0 else 1024+step*256}]={{{step+1}}};')
                    def user(i, active):
                        compile(f'user{i}', f'extern volatile int data[]; int user_{i}(void){{return '+ ('data[0]' if active else '3')+';}')
                    data(0)
                    for i in range(24): user(i, True)
                    flags=[BINARY, '--no-fork', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', '/timestamp:0', 'entry.obj', 'data.obj', *[f'user{i}.obj' for i in range(24)]]
                    for step in range(4):
                        if step == 1:
                            # Either all owner references are replaced in the
                            # same transaction, or all but the last retire in
                            # a preceding transaction.
                            for i in range(23 if retire_first else 24): user(i, False)
                        elif step == 2 and retire_first:
                            user(23, False)
                        if step and not (step == 1 and retire_first): data(step)
                        log=run([*flags, '/out:out.exe'])
                        if step: self.assertIn('patch-link:', log)
                        run([*flags, '/out:scratch/out.exe'], fresh=True)
                        expected=24 if step==0 else 70 if step==1 and retire_first else 72
                        for path in [d/'out.exe', d/'scratch/out.exe']:
                            result=pe.run(path)
                            self.assertIsNone(result.fault, result)
                            self.assertEqual(result.exit_code, expected, result)
                        self.assertIn('null-link:', run([*flags, '/out:out.exe']))

if __name__ == '__main__': unittest.main()
