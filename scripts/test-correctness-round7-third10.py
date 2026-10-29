#!/usr/bin/env python3
"""Regressions for correctness round 7, F1354--F1363."""
from pathlib import Path
import sys
import os
import subprocess
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def test_f1354_double_dash_ends_gnu_arguments(self):
        (self.root / 'ld').symlink_to(self.binary)
        f = self.obj('f', '.globl f\nf: ret\n')
        g = self.obj('g', '.globl g\ng: ret\n')
        for tail in [[g], ['-s', g], ['--start-group', g]]:
            for reference in [True, False]:
                result = self.tool(['ld' if reference else self.root / 'ld', '-shared', '-o', 'out', f, '--', *tail])
                self.assertEqual(result.returncode, 0, result.stderr)
                names = Elf(self.root / 'out').symbols()
                self.assertIn('f', names)
                self.assertNotIn('g', names)
        result = self.tool([self.root / 'ld', '-shared', '-o', 'out', '--', f, g])
        self.assertNotEqual(result.returncode, 0)
        if os.name == 'posix':
            for reference in [True, False]:
                binary = 'ld' if reference else self.root / 'ld'
                result = subprocess.run([os.fsencode(binary), b'-shared', b'-o', b'out',
                                         os.fsencode(f), b'--', b'ignored-\xff.o'], cwd=self.root,
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('f', Elf(self.root / 'out').symbols())
        result, _ = self.link('ld.lld', [f], ['--'])
        self.assertNotEqual(result.returncode, 0)

    def test_f1355_multilib_target_from_emulation_or_archive(self):
        x64 = self.obj('x64', '.globl foo\nfoo: ret\n')
        x32 = self.obj('x32', '.globl foo\nfoo: ret\n', 'i386-linux-gnu')
        bar = self.obj('bar', '.globl bar\nbar: call foo\nret\n', 'i386-linux-gnu')
        for directory, obj in [('d64', x64), ('d32', x32)]:
            (self.root / directory).mkdir()
            self.checked(['ar', 'rc', directory + '/libfoo.a', obj])
        self.checked(['ar', 'rc', 'libbar.a', bar])
        (self.root / 'format.ld').write_text('OUTPUT_FORMAT(elf32-little)')
        for prefix in [['-m', 'elf_i386'], ['-m', 'elf_i386', '--nostdlib', '-T', 'format.ld'], ['--whole-archive', 'libbar.a', '--no-whole-archive'],
                       ['-m', 'elf_i386', '--whole-archive', 'libbar.a', '--no-whole-archive']]:
            flags = ['-shared', *prefix, '-Ld64', '-Ld32', '--whole-archive', '-lfoo']
            for reference in ([True, False] if '-m' in prefix else [False]):
                result, path = self.link('bald', [], flags, reference=reference)
                self.assertEqual(result.returncode, 0, (prefix, reference, result.stderr))
                self.assertEqual(path.read_bytes()[4], 1)
                self.assertIn('foo', Elf(path).symbols())

    def test_f1356_llvm_expression_types_match_version_patterns(self):
        for name, demangled in [
            ('_Z1qI1XEDTclsrNT_1BIS1_EE1ffp_EES1_', 'decltype(X::B<X>::f(fp)) q<X>(X)'),
            ('_Z2szIiEDTplszfp_atT_ES0_', 'decltype(sizeof (fp) + alignof (int)) sz<int>(int)'),
            ('_Z7newexprIiEDTcmcmnw_T_Ena_A2_S0_EcvPS0_LDnEES0_',
             'decltype(new int, new[] int [2], (int*)(nullptr)) newexpr<int>(int)')]:
            obj = self.obj('expr', '.globl ' + name + '\n' + name + ': ret\n')
            script = self.root / 'v.map'
            script.write_text('V1 { global: extern "C++" { "' + demangled + '"; }; local: *; };')
            for reference in [True, False]:
                result, image = self.link('ld.lld', [obj], ['-shared', '--no-undefined-version',
                                                          '--version-script=' + str(script)], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(name, Elf(image).symbols('.dynsym'))

    def test_f1357_positional_target_controls_later_inputs(self):
        f = self.obj('f', '.globl f\nf: ret\n')
        g = self.obj('g', '.globl g\ng: ret\n')
        (self.root / 'mode.ld').write_text('TARGET(binary)')
        (self.root / 'blob.bin').write_bytes(b'blob')
        for files in [[f, 'mode.ld', 'g.o'], [f, 'mode.ld', 'blob.bin'],
                      [f, 'mode.ld', '-b', 'elf64-x86-64', 'g.o']]:
            for reference in [True, False]:
                result, image = self.link('bald', files, ['-shared'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                names = Elf(image).symbols()
                if '-b' in files:
                    self.assertIn('g', names)
                    self.assertNotIn('_binary_g_o_start', names)
                else:
                    self.assertNotIn('g', names)
                    self.assertIn('_binary_' + str(files[-1]).replace('.', '_') + '_start', names)
        (self.root / 'raw.ld').write_text('TARGET(binary) SECTIONS { .text : { *(.text) } }')
        for reference in [True, False]:
            result, image = self.link('bald', [f, '-T', 'raw.ld'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(image.read_bytes(), b'\xc3', reference)
        (self.root / 'raw.ld').write_text('TARGET(binary) OUTPUT_FORMAT(elf64-x86-64) SECTIONS { .text : { *(.text) } }')
        result, image = self.link('bald', [f], ['-T', 'raw.ld'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(image.read_bytes()[:4], b'\x7fELF')

    def test_f1358_nonrel_elf_archive_members_are_skipped(self):
        h = self.obj('h', '.globl h\nh: ret\n')
        g = self.obj('g', '.globl g\ng: ret\n')
        z = self.obj('z', '.globl z\nz: call h@PLT\ncall g\nret\n')
        self.checked(['ld', '-shared', h, '-soname', 'libhs.so', '-o', 'libhs_m.so'])
        self.checked(['ld', h, '-e', 'h', '-o', 'exec'])
        self.checked(['ar', 'rc', 'mix.a', g, 'libhs_m.so', 'exec'])
        for flavor in ['bald', 'ld.lld']:
            for whole in [[], ['--whole-archive']]:
                result, image = self.link(flavor, [z, *whole, 'mix.a'], ['-shared'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'neither ET_REL nor LLVM bitcode', result.stderr)
                names = Elf(image).symbols()
                self.assertIn('g', names)
                self.assertEqual(names['h'][4], 0)

    def test_f1359_arm_has_an_empty_rela_iplt_range(self):
        obj = self.obj('ifunc', '.syntax unified\n.text\n.globl _start\n_start: bl f\nbx lr\n'
                       '.type f,%gnu_indirect_function\n.globl f\nf: bx lr\n.data\n'
                       '.long __rel_iplt_start,__rel_iplt_end,__rela_iplt_start,__rela_iplt_end\n',
                       'armv7a-linux-gnueabihf')
        for warm in [False, True, True]:
            result, image = self.link('bald', [obj], ['-static'], warm=warm)
            self.assertEqual(result.returncode, 0, result.stderr)
            elf = Elf(image)
            symbols = elf.symbols()
            rel_start, rel_end = [symbols[n][0] for n in ['__rel_iplt_start', '__rel_iplt_end']]
            rela_start, rela_end = [symbols[n][0] for n in ['__rela_iplt_start', '__rela_iplt_end']]
            self.assertEqual(rel_end - rel_start, 8)
            self.assertEqual(rela_start, rel_end)
            self.assertEqual(rela_start, rela_end)

    def test_f1360_partial_sframe_tolerates_losing_comdat_references(self):
        objects = []
        for name in ['a', 'b']:
            source = self.root / (name + '.cc')
            source.write_text('inline int foo(int x) { return x+1; } extern "C" int ' + name + '(int x) { return foo(x); }')
            obj = source.with_suffix('.o')
            self.checked(['g++', '-O1', '-fno-inline', '-fno-exceptions', '-fno-omit-frame-pointer',
                          '-Wa,--gsframe', '-c', source, '-o', obj])
            objects.append(obj)
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, objects, ['-r'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('.sframe', Elf(image).sections)
            partial = self.root / 'partial.o'
            partial.write_bytes(image.read_bytes())
            result, image = self.link(flavor, [partial], ['-shared'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue({'a', 'b', '_Z3fooi'} <= set(Elf(image).symbols()))

    def test_f1361_linkonce_group_pairing_compares_symbols(self):
        for extra in ['', 'different', 'local', 'nonkey', 'binding', 'type', 'visibility']:
            old_name = 'foo3' if extra == 'nonkey' else 'foo'
            linkonce = self.obj('old', '.section .gnu.linkonce.t.foo,"ax",@progbits\n'
                                '.weak ' + old_name + '\n.type ' + old_name + ',@function\n' + old_name + ': ret\n')
            group_name = 'foo3' if extra in ['different', 'nonkey'] else 'foo'
            group = self.obj('new', '.section .text.foo,"axG",@progbits,foo,comdat\n'
                             + ('.globl ' if extra == 'binding' else '.weak ') + group_name + '\n.type ' + group_name +
                             (',@object\n' if extra == 'type' else ',@function\n') + group_name + ': ret\n'
                             + ('.hidden ' + group_name + '\n' if extra == 'visibility' else '')
                             + ('local: \n' if extra == 'local' else ''))
            for flavor in ['bald', 'ld.lld']:
                for objects in [[linkonce, group], [group, linkonce]]:
                    sizes = []
                    for reference in [True, False]:
                        result, image = self.link(flavor, objects, ['-shared'], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        elf = Elf(image)
                        sizes.append(sum(h[5] for h in elf.sections.values() if h[2] & 4 and h[1] == 1))
                        if extra == 'different':
                            self.assertTrue({'foo', 'foo3'} <= set(elf.symbols()))
                    self.assertEqual(sizes[0], sizes[1], (extra, flavor, objects))

    def test_f1362_start_stop_matches_pinned_reference(self):
        start = self.obj('start', '.globl _start\n_start: ret\n'
                         '.quad __start_mystr,__stop_mystr,__start_mycst,__stop_mycst\n')
        objects = [start]
        for name, value in [('a', 1), ('b', 3)]:
            objects.append(self.obj(name, '.section mystr,"aMS",@progbits,1\n.asciz "' + name +
                                    '"\n.asciz "discard' + name + '"\n.section mycst,"aM",@progbits,4\n.long '
                                    + str(value) + ',99\n'))
        for flavor in ['ld.lld', 'bald']:
            for reference, warm in [(True, False), (False, False), (False, True), (False, True)]:
                result, image = self.link(flavor, objects, ['--gc-sections', '-z', 'nostart-stop-gc'],
                                          warm=warm, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                elf = Elf(image)
                symbols = elf.symbols()
                # GNU's suffix folding shares a/b with discarda/discardb.
                string_size = 0 if flavor == 'ld.lld' else (18 if reference else 22)
                self.assertEqual(symbols['__stop_mystr'][0] - symbols['__start_mystr'][0], string_size)
                self.assertEqual(symbols['__stop_mycst'][0] - symbols['__start_mycst'][0], 0 if flavor == 'ld.lld' else 12)

    def test_f1363_mapped_executable_keeps_old_pages(self):
        child = """import ctypes,hashlib,os,sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
with open(sys.argv[1], 'rb') as f:
    size = os.fstat(f.fileno()).st_size
    address = libc.mmap(None, size, 1, 2, f.fileno(), 0)
assert address != ctypes.c_void_p(-1).value
# Only the mapping retains the inode; no descriptor remains open.
print(hashlib.sha256(ctypes.string_at(address, size)).hexdigest(), flush=True)
sys.stdin.readline()
print(hashlib.sha256(ctypes.string_at(address, size)).hexdigest(), flush=True)
"""
        for warm in [False, True]:
            obj = self.obj('mapped', '.globl _start\n_start: ret\n.section .rodata\n.asciz "old"\n')
            for _ in range(2):
                result, image = self.link('bald', [obj], warm=warm)
                self.assertEqual(result.returncode, 0, result.stderr)
            inode = image.stat().st_ino
            process = subprocess.Popen([sys.executable, '-c', child, str(image)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            try:
                original = process.stdout.readline()
                self.assertTrue(original.strip())
                obj = self.obj('mapped', '.globl _start\n_start: nop; ret\n.section .rodata\n.asciz "new"\n')
                result, image = self.link('bald', [obj], warm=warm)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotEqual(inode, image.stat().st_ino)
                process.stdin.write('check\n')
                process.stdin.flush()
                self.assertEqual(process.stdout.readline(), original)
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdin.close()
                process.stdout.close()


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
