#!/usr/bin/env python3
"""Resolution and protection edits must agree with a complete link (F2055–61)."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
ARCHIVE = '--archive' in sys.argv
if ARCHIVE:
    sys.argv.remove('--archive')


class Transitions(unittest.TestCase):
    def case(self, before, after, fixed='', shared='', expected=7, mode='-pie', safe=False):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            (d / 'ld.lld').symlink_to(BINARY)
            env = dict(os.environ, BALD_CACHE=str(d / 'cache'), RAYON_NUM_THREADS='1')

            def run(args, fresh=False):
                r = subprocess.run(args, cwd=d, env=dict(env, BALD_CACHE='off') if fresh else env,
                                   capture_output=True, timeout=120)
                self.assertEqual(r.returncode, 0, r.stderr.decode())
                return r

            def compile(name, source):
                (d / (name + '.c')).write_text('int check(void); int read_s(void); int callback(void);\n' + source)
                run(['clang', '-O1', '-fPIE', '-fno-inline', '-c', name + '.c', '-o', name + '.o'])

            (d / 'start.s').write_text('.globl _start\n_start: call probe\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
            run(['gcc', '-c', 'start.s', '-o', 'start.o'])
            compile('fixed', fixed)
            extra = []
            if shared:
                (d / 'shared.c').write_text(shared)
                run(['gcc', '-O1', '-shared', '-fPIC', 'shared.c', '-o', 'libu.so'])
                extra = ['--no-as-needed', './libu.so', '--rpath', str(d),
                         '--dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
            flags = [mode, '--eh-frame-hdr', *(['--dynamic-linker', '/lib64/ld-linux-x86-64.so.2'] if mode == '-pie' else []), '--incremental', '--stats', 'start.o', 'fixed.o', 'libedit.a' if ARCHIVE else 'edit.o', *extra]
            for step, source in enumerate([before, after, before, after]):
                compile('edit', source)
                if ARCHIVE:
                    (d / 'libedit.a').unlink(missing_ok=True)
                    run(['ar', 'rcs', 'libedit.a', 'edit.o'])
                log = run([str(d / 'ld.lld'), *flags, '-o', 'out']).stderr.decode()
                run([str(d / 'ld.lld'), *flags, '-o', 'fresh'], True)
                if step and not safe:
                    self.assertNotIn('replace-link:', log)
                run(['/usr/bin/ld', *[f for f in flags if f not in ['--incremental', '--stats']], '-o', 'reference'], True)
                # Dynamic binding and visibility are loader inputs, even when both
                # binaries happen to run against the currently installed DSO.
                def dynamic(file):
                    return [line.split()[3:] for line in run(['readelf', '--dyn-syms', '-W', file]).stdout.decode().splitlines() if ' UND ' in line]
                self.assertEqual(dynamic('out'), dynamic('fresh'))
                actual = subprocess.run([str(d / 'out')], cwd=d, capture_output=True).returncode
                oracle = subprocess.run([str(d / 'fresh')], cwd=d, capture_output=True).returncode
                self.assertEqual(actual, oracle, log)
                self.assertEqual(actual, subprocess.run([str(d / 'reference')], cwd=d, capture_output=True).returncode)
                if step % 2:
                    self.assertEqual(actual, expected, log)
                    reasons = {
                        'test_demote': 'a pinned binding changed',
                        'test_common': 'old non-section definitions',
                        'test_common_to_weak': 'old non-section definitions',
                        'test_absolute': 'old non-section definitions',
                        'test_function_data': "a changed object's data moved",
                        'test_relro': "a changed object's data moved",
                        'test_hidden_reference': 'undefined visibility needs a full link',
                        'test_protected': 'would export h',
                        'test_import_strength': 'an import lost its last strong reference',
                        'test_import_still_strong': 'replace-link:',
                        'test_unchanged_hidden_reference': 'replace-link:',
                    }
                    self.assertIn(reasons[self._testMethodName], log)
                    if self._testMethodName == 'test_import_strength':
                        (d / 'libu.so').rename(d / 'current.so')
                        (d / 'older.c').write_text('int k(void){return 0;}')
                        run(['gcc', '-shared', '-fPIC', 'older.c', '-o', 'libu.so'])
                        for image in ['out', 'fresh', 'reference']:
                            result = subprocess.run([str(d / image)], cwd=d, capture_output=True)
                            self.assertEqual(result.returncode, 1, result.stderr.decode())
                        (d / 'current.so').replace(d / 'libu.so')

    def test_demote(self):
        self.case('int f(void){return 9;} int probe(void){return f();}',
                  '__attribute__((weak)) int f(void){return 9;} int probe(void){return f();}',
                  '__attribute__((weak)) int f(void){return 7;}')

    def test_common(self):
        self.case('int c[4] __attribute__((common)); int probe(void){return 1;}',
                  'int c[2000] __attribute__((common)); int probe(void){return check();}',
                  'extern int c[]; int check(void){c[1999]=7; return c[1999];}')

    def test_common_to_weak(self):
        self.case('int s[4] __attribute__((common)); int probe(void){return read_s();}',
                  '__attribute__((weak)) int s[4]={7}; int probe(void){return read_s();}',
                  'extern int s[]; int read_s(void){return s[0];}')

    def test_absolute(self):
        self.case('__asm__(".globl s\\n.set s, 3"); int probe(void){return read_s();}',
                  '__asm__(".globl s\\n.set s, 7"); int probe(void){return read_s();}',
                  'extern char s[]; int read_s(void){return (long)s;}', mode='-no-pie')

    def test_function_data(self):
        self.case('int s(void){return 3;} int probe(void){return s();}',
                  'int s[4]={7}; int probe(void){return s[0]++;}',
                  'extern char s[]; void *address(void){return s;}')

    def test_relro(self):
        self.case('extern int x,y; int *const p[2]={&x,&y}; int probe(void){return *p[0];}',
                  'extern int x,y; int *p[2]={&x,&y}; int probe(void){int n=*p[0];p[0]=p[1];return n;}',
                  'int x=7,y=9;')

    def test_hidden_reference(self):
        self.case('int probe(void){return callback();}',
                  'extern int h(void) __attribute__((visibility("hidden"))); int probe(void){return h()+callback();}',
                  'int h(void){return 7;}',
                  'extern int h(void) __attribute__((weak)); int callback(void){return h?h():0;}')

    def test_unchanged_hidden_reference(self):
        self.case('extern int h(void) __attribute__((visibility("hidden"))); int probe(void){return h();}',
                  'extern int h(void) __attribute__((visibility("hidden"))); int probe(void){volatile int n=h();return n;}',
                  'int h(void){return 7;}', safe=True)

    def test_protected(self):
        self.case('int probe(void){return callback();}',
                  '__attribute__((visibility("protected"))) int h(void){return 7;} int probe(void){return callback();}',
                  shared='extern int h(void) __attribute__((weak)); int callback(void){return h?h():0;}')

    def test_import_strength(self):
        self.case('extern int k(void) __attribute__((weak)); extern int h(void); int probe(void){return h()+(k?k():0);}',
                  'extern int k(void) __attribute__((weak)); extern int h(void) __attribute__((weak)); int probe(void){return (h?h():1)+(k?k():0);}',
                  shared='int h(void){return 7;} int k(void){return 0;}')

    def test_import_still_strong(self):
        self.case('extern int k(void) __attribute__((weak)); extern int h(void); int probe(void){return h()+(k?k():0);}',
                  'extern int k(void) __attribute__((weak)); extern int h(void) __attribute__((weak)); int probe(void){return (h?h():1)+(k?k():0);}',
                  'extern int h(void); int held(void){return h();}',
                  shared='int h(void){return 7;} int k(void){return 0;}', safe=True)


if __name__ == '__main__':
    unittest.main()
