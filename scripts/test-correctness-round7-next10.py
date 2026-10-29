#!/usr/bin/env python3
"""Regression coverage for correctness round 7, F1344--F1353."""
from pathlib import Path
import sys
import random
import struct
import unittest

from correctness_completion_support import Audit, elf_object
from correctness_elf_support import Elf


class Round7(Audit):
    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return path

    def linked(self, flavor, objects, flags=(), warm=False):
        result, image = self.link(flavor, objects, flags, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Elf(image)

    def test_f1344_equal_load_and_runtime_regions_consume_space_once(self):
        obj = self.obj('regions', '.globl _start\n_start: ret\n.section .r2,"aw"\n.quad 1,2,3,4\n.section .r3,"aw"\n.quad 5\n')
        for load in ['RAM', 'ALIAS', 'ROM']:
            script = self.script('MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 4K '
                                 'RAM : ORIGIN = 0x8000, LENGTH = 40 } '
                                 'REGION_ALIAS("ALIAS", RAM); SECTIONS { '
                                 '.text : { *(.text) } > ROM '
                                 '.r2 : { *(.r2) } > RAM AT> ' + load + ' '
                                 '.r3 : { *(.r3) } > RAM }')
            for flavor in ['ld.lld', 'bald']:
                for warm in [False, True, True]:
                    e = self.linked(flavor, [obj], ['-T', script], warm)
                    self.assertEqual(e.sections['.r2'][3], 0x8000)
                    self.assertEqual(e.sections['.r3'][3], 0x8020)

    def test_f1345_lld_load_region_does_not_choose_runtime_region(self):
        obj = self.obj('flash', '.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 3\n')
        for explicit in ['', '> RAM']:
            script = self.script('MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 64K '
                                 'RAM (w) : ORIGIN = 0x20000000, LENGTH = 8K } '
                                 'SECTIONS { .text : { *(.text) } '
                                 '.data : { *(.data) } ' + explicit + ' AT> FLASH '
                                 '.bss : { *(.bss) } }')
            for flavor in ['ld.lld', 'bald']:
                for warm in [False, True, True]:
                    e = self.linked(flavor, [obj], ['-T', script], warm)
                    load = 0x08000000 + e.sections['.text'][5]
                    runtime = 0x20000000 if explicit or flavor == 'ld.lld' else load
                    self.assertEqual(e.sections['.data'][3], runtime)
                    self.assertEqual(e.sections['.bss'][3], 0x20000000 + (8 if runtime == 0x20000000 else 0))
                    segment = next(p for p in e.segments if p[0] == 1 and p[3] <= runtime < p[3] + p[6])
                    self.assertEqual(segment[4] + runtime - segment[3], load)

    def test_f1346_F1415_aarch64_prel_fields_are_signed_in_both_modes(self):
        for target, byteorder in [('aarch64-linux-gnu', 'little'), ('aarch64_be-linux-gnu', 'big')]:
            for directive, bits in [('.hword', 16), ('.word', 32)]:
                obj = self.obj('prel', '.data\n.globl _start\n_start: ' + directive + ' far - .\n', target)
                bound = 1 << (bits - 1)
                for value in [-bound - 1, -bound, -1, 0, bound - 1, bound, (1 << bits) - 1, 1 << bits]:
                    flags = ['--defsym=far=_start+' + str(value)]
                    valid = -bound <= value < bound
                    for flavor in ['bald', 'ld.lld']:
                        for reference in ([False, True] if flavor == 'ld.lld' else [False]):
                            result, image = self.link(flavor, [obj], flags, reference=reference)
                            self.assertEqual(result.returncode == 0, valid, (value, flavor, reference, result.stderr))
                            if valid:
                                e = Elf(image)
                                field = e.section_bytes(e.sections['.data'])[:bits // 8]
                                self.assertEqual(int.from_bytes(field, byteorder), value % (1 << bits))

    def test_f1347_gnu_lists_preserve_tls_and_ifunc_interposition(self):
        (self.root / 'library.c').write_text('''__thread int tv=5;
int readtv(void){return tv;}
static int impl(void){return 7;} static void *resolve(void){return impl;}
int status(void) __attribute__((ifunc("resolve")));
int lib_call(void){return status();} int other(void){return 0;}
''')
        (self.root / 'main.c').write_text('''#include <stdio.h>
__thread int tv=1; int status(void){return 5;}
int readtv(void); int lib_call(void);
int main(void){printf("%d %d\\n",readtv(),lib_call());}
''')
        self.checked(['gcc', '-fPIC', '-O1', '-c', 'library.c', '-o', 'library.o'])
        self.checked(['gcc', '-c', 'main.c', '-o', 'main.o'])
        listing = self.root / 'dynamic.list'
        listing.write_text('{ other; };')
        for options in [['--dynamic-list=' + str(listing)], ['--dynamic-list-data'],
                        ['--dynamic-list-cpp-typeinfo'], ['--dynamic-list-cpp-new']]:
            for symbolic in [[], ['-Bsymbolic-functions'], ['-Bsymbolic']]:
                flags = ['-shared', *options, *symbolic]
                self.checked(['ld', *flags, 'library.o', '-o', 'libprobe.so'])
                self.checked(['gcc', 'main.o', '-L.', '-lprobe', '-Wl,-rpath,' + str(self.root),
                              '-rdynamic', '-o', 'client'])
                expected = self.checked([self.root / 'client'])
                result, _ = self.link('bald', [self.root / 'library.o'], flags, output='libprobe.so')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.checked([self.root / 'client']), expected, (options, symbolic))
                if not symbolic or symbolic == ['-Bsymbolic-functions']:
                    self.assertEqual(expected, b'1 5\n')

    def test_f1348_ignored_x86_undefineds_do_not_become_loader_imports(self):
        (self.root / 'ld').symlink_to(self.binary)
        source = self.root / 'ignored.c'
        source.write_text('int missing_fn(void); int main(int c,char**v){if(c>1)return missing_fn();return 0;}')
        for compile_flags in [[], ['-fPIC'], ['-fPIE']]:
            self.checked(['gcc', '-O1', *compile_flags, '-c', source, '-o', 'ignored.o'])
            for mode in [[], ['-no-pie']]:
                for policy in ['--unresolved-symbols=ignore-all', '--unresolved-symbols=ignore-in-object-files',
                               '--warn-unresolved-symbols', '-z,undefs', '--noinhibit-exec']:
                    self.checked(['gcc', '-B' + str(self.root), 'ignored.o', *mode,
                                  '-Wl,-z,now', '-Wl,' + policy, '-o', 'client'])
                    e = Elf(self.root / 'client')
                    self.assertNotIn('missing_fn', e.symbols(dynamic=True))
                    self.checked([self.root / 'client'])

        riscv = self.obj('riscv-ignored', '.globl _start\n_start: call missing_fn@plt\n', 'riscv64-linux-gnu')
        e = self.linked('bald', [riscv], ['-pie', '--dynamic-linker=/lib/ld-linux-riscv64-lp64d.so.1',
                                        '--unresolved-symbols=ignore-all'])
        self.assertIn('missing_fn', e.symbols(dynamic=True))

    def test_f1349_displaced_dso_tls_definitions_obey_input_order(self):
        for tls in [False, True]:
            source = self.root / 'provider.c'
            source.write_text(('__thread ' if tls else '') + 'int xv=9; int lib_get(void){return xv;}')
            self.checked(['gcc', '-fPIC', '-c', source, '-o', 'provider.o'])
            library = self.root / 'libprovider.so'
            self.checked(['ld', '-shared', 'provider.o', '-o', library])
            for typed in ['untyped-data', 'implicit-tls', 'raw-notype-tls', 'typed-opposite']:
                if typed == 'typed-opposite':
                    declaration = ('.data' if tls else '.section .tdata,"awT",@progbits') + '\n.globl xv\n.type xv,@' + ('object' if tls else 'tls_object') + '\nxv: .long 5\n'
                else:
                    declaration = ('.data' if typed == 'untyped-data' else '.section .tdata,"awT",@progbits') + '\n.globl xv\nxv: .long 5\n'
                regular = self.obj('regular', declaration)
                if typed == 'raw-notype-tls':
                    # Assemblers infer STT_TLS from .tdata. Exercise an actual
                    # NOTYPE label independently of that assembly convenience.
                    image = Elf(regular)
                    self.assertEqual(image.symbols()['xv'][2], 6)
                    table = image.sections['.symtab']
                    strings = image.section_bytes(image.headers[table[6]])
                    data = bytearray(image.data)
                    for at in range(table[4], table[4] + table[5], table[9]):
                        name = Elf.string(strings, int.from_bytes(data[at:at + 4], 'little'))
                        if name == 'xv':
                            data[at + 4] &= 0xf0
                    regular.write_bytes(data)
                    self.assertEqual(Elf(regular).symbols()['xv'][2], 0)
                elif typed == 'implicit-tls':
                    self.assertEqual(Elf(regular).symbols()['xv'][2], 6)
                elif typed == 'untyped-data':
                    self.assertEqual(Elf(regular).symbols()['xv'][2], 0)
                for first in [False, True]:
                    objects = [regular, library] if first else [library, regular]
                    reference = self.tool(['ld', '-shared', *objects, '-o', 'reference'])
                    result, _ = self.link('bald', objects, ['-shared'])
                    self.assertEqual(result.returncode == 0, reference.returncode == 0,
                                     (tls, typed, first, result.stderr, reference.stderr))
                    if reference.returncode:
                        self.assertIn(b'TLS', result.stderr)
                        self.assertIn(b'xv', result.stderr)
                reference = self.tool(['ld', '-shared', '--as-needed', library, regular, '-o', 'reference'])
                result, _ = self.link('bald', [library, regular], ['-shared', '--as-needed'])
                self.assertEqual(result.returncode == 0, reference.returncode == 0, (tls, typed, result.stderr, reference.stderr))

        # A DSO TLS symbol is still TLS if its section lacks SHF_TLS.
        plain = self.obj('plain', '.data\n.globl xv\n.type xv,@object\nxv: .long 5\n')
        unusual = self.root / 'unusual.so'
        self.checked(['ld', '-shared', plain, '-o', unusual])
        e = Elf(unusual)
        table = e.sections['.dynsym']
        strings = e.section_bytes(e.headers[table[6]])
        data = bytearray(e.data)
        for at in range(table[4], table[4] + table[5], table[9]):
            if Elf.string(strings, struct.unpack_from('<I', data, at)[0]) == 'xv':
                data[at + 4] = (data[at + 4] & 0xf0) | 6
        unusual.write_bytes(data)
        reference = self.tool(['ld', '-shared', unusual, plain, '-o', 'reference'])
        result, _ = self.link('bald', [unusual, plain], ['-shared'])
        self.assertNotEqual(reference.returncode, 0)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'TLS', result.stderr)

    def test_f1350_gnu_archive_names_only_match_literal_file_selectors(self):
        self.obj('entry', '.globl _start\n_start: call foo\n')
        self.obj('foo', '.globl foo\n.section .text.foo,"ax"\nfoo: ret\n')
        self.checked(['ar', 'rc', 'libfoo.a', 'foo.o'])
        selectors = [p + '(.text.foo)' for p in ['*libfoo.a', 'lib*', '*foo.a', 'libfoo.a', '*foo.o', 'lib*:foo*']]
        selectors += ['*(EXCLUDE_FILE(*libfoo.a) .text.foo)',
                      'EXCLUDE_FILE(*libfoo.a) *(.text.foo)']
        for selector in selectors:
            script = self.script('SECTIONS { . = 0x400000; .special : { ' + selector + ' } .text : { *(.text*) } }')
            for flavor, reference in [('bald', 'ld'), ('ld.lld', 'ld.lld')]:
                result = self.tool([reference, '-u', 'foo', '-T', script, 'entry.o', 'libfoo.a', '-o', 'reference'])
                self.assertEqual(result.returncode, 0, (selector, flavor, result.stderr))
                expected = Elf(self.root / 'reference')
                e = self.linked(flavor, ['entry.o', 'libfoo.a'], ['-u', 'foo', '-T', script])
                def owner(image):
                    return list(image.sections)[image.symbols()['foo'][4]]
                self.assertEqual(owner(e), owner(expected), (selector, flavor))

    def test_f1351_mixed_overlapping_sort_patterns_match_gnu_tree(self):
        self.obj('sort', '.section .s.b,"a"\n.p2align 3\n.globl mb\nmb: .byte 0x11\n'
                 '.section .s.a,"a"\n.globl ma\nma: .byte 0x12\n'
                 '.section .s.1,"a"\n.p2align 2\n.globl m1\nm1: .byte 0x13\n'
                 '.section .s.c,"a"\n.p2align 4\n.globl mc\nmc: .byte 0x14\n')
        patterns = ['SORT_BY_ALIGNMENT(.s.a*) SORT_BY_NAME(.s.*)',
                    'SORT_BY_NAME(.s.*) SORT_BY_ALIGNMENT(.s.a*)',
                    '.s.* SORT_BY_ALIGNMENT(.s.a*)',
                    'SORT_BY_NAME(.s.*) SORT_BY_ALIGNMENT(.s.*)',
                    'SORT_BY_ALIGNMENT(.s.*) SORT_BY_NAME(.s.*)']
        rng = random.Random(1351)
        wrappers = ['', 'SORT_BY_NAME', 'SORT_BY_ALIGNMENT', 'REVERSE',
                    'SORT_BY_INIT_PRIORITY', 'SORT_BY_NAME(SORT_BY_ALIGNMENT',
                    'SORT_BY_ALIGNMENT(SORT_BY_NAME']
        for _ in range(120):
            parts = []
            for selector in ['.s.*', *rng.sample(['.s.a*', '.s.[ab]', '.s.1'], rng.choice([1, 2]))]:
                wrapper = rng.choice(wrappers)
                parts.append(wrapper + '(' + selector + ')' * (wrapper.count('(') + 1) if wrapper else selector)
            rng.shuffle(parts)
            patterns.append(' '.join(parts))
        for pattern in patterns:
            script = self.script('SECTIONS { . = 0x10000; .ordered : { sort.o(' + pattern + ') } }')
            self.checked(['ld', '-T', script, 'sort.o', '-e', '0', '-o', 'reference'])
            expected = Elf(self.root / 'reference')
            e = self.linked('bald', ['sort.o'], ['-T', script, '-e', '0'])
            for name in ['ma', 'mb', 'mc', 'm1']:
                self.assertEqual(e.symbols()[name][0], expected.symbols()[name][0], pattern)

    def test_f1352_lld_section_selector_backslashes_are_escapes(self):
        obj = self.root / 'escape.o'
        slash = chr(92)
        elf_object(obj, [{'name': '.t.a', 'type': 1, 'flags': 2, 'data': bytes([1])},
                         {'name': '.t.' + slash, 'type': 1, 'flags': 2, 'data': bytes([2])}])
        for selector, marker in [('.t.' + slash + 'a', bytes([1])), ('.t.' + slash * 2, bytes([2])),
                                 ('".t.' + slash * 2 + '"', bytes([2]))]:
            script = self.script('SECTIONS { . = 0x10000; .chosen : { *(' + selector + ') } .rest : { *(.t*) } }')
            e = self.linked('ld.lld', [obj], ['-T', script, '-e', '0'])
            self.assertIn('.chosen', e.sections)
            self.assertEqual(e.section_bytes(e.sections['.chosen']), marker)

    def test_f1353_gnu_grouped_short_options_keep_order_and_diagnostics(self):
        (self.root / 'ld').symlink_to(self.binary)
        obj = self.obj('cluster', '.text\n.globl f\nf: ret\nlocal: ret\n.Ltmp: ret\n.section .debug_foo,""\n.byte 1\n', flags=['-Wa,-L'])
        for cluster in ['-sx', '-Ss', '-xs', '-sX', '-sS', '-xX', '-Xx', '-gS', '-ss']:
            self.checked(['ld', '-shared', obj, cluster, '-o', 'reference'])
            expected = Elf(self.root / 'reference')
            result, image = self.link('ld', [obj], ['-shared', cluster])
            self.assertEqual(result.returncode, 0, result.stderr)
            actual = Elf(image)
            relevant = {'f', 'local', '.Ltmp'}
            self.assertEqual(set(actual.symbols()) & relevant, set(expected.symbols()) & relevant, cluster)
            self.assertEqual('.debug_foo' in actual.sections, '.debug_foo' in expected.sections, cluster)
            self.assertEqual(b'grouped short command line options are deprecated' in result.stderr, cluster != '-ss')
        for cluster in ['-sx', '-ss']:
            result, _ = self.link('ld', [obj], ['-shared', '--fatal-warnings', cluster])
            self.assertEqual(result.returncode == 0, cluster == '-ss')
        for cluster in ['-sLfoo', '-sxo']:
            reference = self.tool(['ld', '-shared', obj, cluster, '-o', 'reference'])
            result, _ = self.link('ld', [obj], ['-shared', cluster])
            self.assertNotEqual(reference.returncode, 0)
            self.assertNotEqual(result.returncode, 0)
        result, _ = self.link('ld.lld', [obj], ['-shared', '-sx'])
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
