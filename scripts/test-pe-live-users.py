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

    def test_zero_sized_private_boundary_keeps_its_exact_owner(self):
        for target in ['i686', 'x86_64', 'aarch64']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-private-boundary-') as directory:
                d = Path(directory); (d/'scratch').mkdir()
                prefix = '_' if target == 'i686' else ''
                def run(args, fresh=False):
                    result = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'), capture_output=True, timeout=90)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    return result.stderr.decode()
                def asm(name, text):
                    (d/(name+'.s')).write_text(text)
                    run(['clang', '-target', target+'-pc-windows-msvc', '-c', name+'.s', '-o', name+'.obj'])
                (d/'entry.c').write_text('extern volatile int boundary[]; int helper(void); int entry(void){return helper()+boundary[0];}')
                run(['clang', '-target', target+'-pc-windows-msvc', '-c', 'entry.c', '-o', 'entry.obj'])
                word = '.long' if prefix else '.quad'
                asm('peer', f'.section .data$C,"dw"\n.long 40\n.data\n{word} {prefix}entry\n')
                flags = ['--no-fork', '--threads=1', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', 'entry.obj', 'boundary.obj', 'peer.obj']
                for step in range(6):
                    body = f'mov w0,#{step+1}\nret' if target == 'aarch64' else f'movl ${step+1},%eax\nret'
                    asm('boundary', f'.text\n.globl {prefix}helper\n{prefix}helper:{body}\n.section .data$B,"dw"\n.globl {prefix}boundary\n{prefix}boundary:\n')
                    log = run([BINARY, *flags, '/out:out.exe'])
                    if step:self.assertIn('patch-link:', log, log)
                    run([CONTROL, *flags, '/out:scratch/control.exe'], True)
                    for path in ['out.exe', 'scratch/control.exe']:
                        for rebased in [False, True]:
                            result = pe.run(d/path, relocate=rebased)
                            self.assertIsNone(result.fault, result)
                            self.assertEqual(result.exit_code, 41+step, result)
                    self.assertIn('null-link:', run([BINARY, *flags, '/out:out.exe']))

    def test_boundary_reference_retains_the_following_private_data(self):
        for target in ['i686', 'x86_64', 'aarch64']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-private-boundary-') as directory:
                d = Path(directory); (d/'scratch').mkdir()
                prefix = '_' if target == 'i686' else ''
                def run(args, fresh=False):
                    result = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'), capture_output=True, timeout=90)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    return result.stderr.decode()
                def asm(name, text):
                    (d/(name+'.s')).write_text(text)
                    run(['clang', '-target', target+'-pc-windows-msvc', '-c', name+'.s', '-o', name+'.obj'])
                (d/'entry.c').write_text('extern volatile int boundary[]; int helper(void); int entry(void){return helper()+boundary[0];}')
                run(['clang', '-target', target+'-pc-windows-msvc', '-c', 'entry.c', '-o', 'entry.obj'])
                word = '.long' if prefix else '.quad'

                flags = ['--no-fork', '--threads=1', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', 'entry.obj', 'boundary.obj', 'peer.obj']
                for step in range(6):
                    asm('peer', f'.section .data,"dw"\n.long {40+step}\n.zero {2048*step}\n.data\n{word} {prefix}entry\n')
                    body = f'mov w0,#1\nret' if target == 'aarch64' else f'movl $1,%eax\nret'
                    if step == 0:asm('boundary', f'.text\n.globl {prefix}helper\n{prefix}helper:{body}\n.section .data,"dw"\n.globl {prefix}boundary\n{prefix}boundary:\n')
                    log = run([BINARY, *flags, '/out:out.exe'])
                    if step:self.assertIn('patch-link:', log, log)
                    run([CONTROL, *flags, '/out:scratch/control.exe'], True)
                    for rebased in [False, True]:
                        expected = pe.run(d/'scratch/control.exe', relocate=rebased)
                        result = pe.run(d/'out.exe', relocate=rebased)
                        self.assertIsNone(expected.fault, expected)
                        self.assertIsNone(result.fault, result)
                        self.assertEqual(result.exit_code, expected.exit_code,
                            (target,step,rebased,result,expected))
                    self.assertIn('null-link:', run([BINARY, *flags, '/out:out.exe']))

    def test_private_boundary_alignment_changes_preserve_fresh_link_semantics(self):
        for target in ['i686', 'x86_64', 'aarch64']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-private-boundary-') as directory:
                d = Path(directory); (d/'scratch').mkdir()
                prefix = '_' if target == 'i686' else ''
                def run(args, fresh=False):
                    result = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'), capture_output=True, timeout=90)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    return result.stderr.decode()
                def asm(name, text):
                    (d/(name+'.s')).write_text(text)
                    run(['clang', '-target', target+'-pc-windows-msvc', '-c', name+'.s', '-o', name+'.obj'])
                (d/'entry.c').write_text('extern volatile int boundary[]; int helper(void); int entry(void){return helper()+boundary[0];}')
                run(['clang', '-target', target+'-pc-windows-msvc', '-c', 'entry.c', '-o', 'entry.obj'])
                asm('before', '.data\n.long 9\n')
                word = '.long' if prefix else '.quad'

                flags = ['--no-fork', '--threads=1', '--stats', '/incremental', '/nodefaultlib', '/entry:entry', '/subsystem:console', '/safeseh:no', '/opt:noref', 'before.obj', 'entry.obj', 'boundary.obj', 'peer.obj']
                for step in range(6):
                    asm('peer', f'.section .data,"dw"\n.p2align {2 if step==0 else 5+step%3}\n.long {40+step}\n.zero {2048*step}\n.data\n{word} {prefix}entry\n')
                    body = f'mov w0,#1\nret' if target == 'aarch64' else f'movl $1,%eax\nret'
                    if step == 0:asm('boundary', f'.text\n.globl {prefix}helper\n{prefix}helper:{body}\n.section .data,"dw"\n.globl {prefix}boundary\n{prefix}boundary:\n')
                    log = run([BINARY, *flags, '/out:out.exe'])
                    # This is a correctness oracle, including any safely declined geometry.
                    if step:self.assertTrue('patch-link:' in log or 'incremental patch declined:' in log, log)
                    run([CONTROL, *flags, '/out:scratch/control.exe'], True)
                    for rebased in [False, True]:
                        expected = pe.run(d/'scratch/control.exe', relocate=rebased)
                        result = pe.run(d/'out.exe', relocate=rebased)
                        self.assertIsNone(expected.fault, expected)
                        self.assertIsNone(result.fault, result)
                        self.assertEqual(result.exit_code, expected.exit_code,
                            (target,step,rebased,result,expected))
                    self.assertIn('null-link:', run([BINARY, *flags, '/out:out.exe']))

    def end_symbols(self, debug):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-private-end-') as directory:
                d=Path(directory);(d/'scratch').mkdir();pre='_' if target=='i686' else '';word='.long' if pre else '.quad'
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode());return result.stderr.decode()
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',target+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                if target=='aarch64':code='adrp x0,data_end\nadd x0,x0,:lo12:data_end\nadrp x1,data\nadd x1,x1,:lo12:data\nsub x0,x0,x1\nret'
                elif pre:code='movl $_data_end,%eax\nsubl $_data,%eax\nret'
                else:code='leaq data_end(%rip),%rax\nleaq data(%rip),%rcx\nsubq %rcx,%rax\nret'
                asm('entry',f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.section .rdata,"dr"\n{word} {pre}entry\n')
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/export:data_end,@3,DATA','entry.obj','data.obj']
                if debug:flags+=['/debug:full','/pdb:out.pdb','/pdbaltpath:out.pdb']
                for step,size in enumerate([4,4096,8192,2048,16384,4]):
                    asm('data',f'.data\n.globl {pre}data,{pre}data_end\n{pre}data:.long 40\n.zero {size-4}\n{pre}data_end:\n')
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,(target,step,log))
                    full=['/pdb:scratch/control.pdb' if f.startswith('/pdb:') else f for f in flags]
                    run([CONTROL,*full,'/out:scratch/control.exe'],True)
                    for path in ['out.exe','scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(d/path,relocate=rebased)
                            self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,size,(target,step,path,result))
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_one_past_end_symbols_follow_their_defining_section(self):self.end_symbols(False)
    def test_one_past_end_symbols_keep_pdb_coordinates_current(self):self.end_symbols(True)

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
