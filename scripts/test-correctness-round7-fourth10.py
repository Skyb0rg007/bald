#!/usr/bin/env python3
"""Regression coverage for round 7, F1364--F1373."""
from pathlib import Path
import sys
import unittest
import struct
from correctness_completion_support import Audit, macho
from correctness_elf_support import Elf


class Round7(Audit):
    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return path

    def linked(self, flavor, objects, flags=(), warm=False, reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, warm=warm, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Elf(image)

    def test_f1364_pinned_function_alignment_changes(self):
        main = self.root / 'm.c'
        main.write_text('#include <stdio.h>\n#include <stdint.h>\nint fa(void);int main(){printf("%d %lu\\n",fa(),(unsigned long)((uintptr_t)fa & 127));}')
        self.checked(['clang', '-O1', '-fPIE', '-c', main, '-o', 'm.o'])
        source = self.root / 'a.c'
        for flavor in ['bald', 'ld.lld']:
            source.write_text('int fa(void){return 1;}')
            self.checked(['clang', '-O1', '-fPIE', '-c', source, '-o', 'a.o'])
            def link(cold=False):
                output = 'cold' if cold else flavor + '.out'
                result = self.tool(['clang', '--ld-path=' + str(self.root / flavor), '-pie',
                                    '-Wl,--incremental,--stats,--no-fork,--threads=1', 'm.o', 'a.o', '-o', output], cache=not cold)
                self.assertEqual(result.returncode, 0, result.stderr)
                return self.root / output
            old = link()
            self.assertNotEqual(Elf(old).symbols()['fa'][0] % 128, 0)
            source.write_text('#include <stdint.h>\n__attribute__((aligned(128))) int fa(void){return (int)((uintptr_t)fa & 127);}')
            self.checked(['clang', '-O1', '-fPIE', '-c', source, '-o', 'a.o'])
            for image in [link(), link(True)]:
                self.assertEqual(Elf(image).symbols()['fa'][0] % 128, 0)
                self.assertEqual(self.checked([image]), b'0 0\n')

    def test_f1365_empty_and_noload_section_growth_is_not_ignored(self):
        main = self.obj('root', '.globl _start\n_start: ret\n.data\n.quad __start_ids,__stop_ids\n')
        base = self.obj('base', '.section ids,"a"\n.long 5\n')
        for flavor in ['bald', 'ld.lld']:
            for incremental in [False, True]:
                flags = ['--incremental'] if incremental else []
                def cached(objects, extra=()):
                    result = self.tool([self.root / flavor, '--stats', '--no-fork', '--threads=1',
                                        *flags, *extra, *objects, '-o', 'out'], cache=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    return Elf(self.root / 'out')
                growing = self.obj('grow', '.globl tx\ntx: ret\n.section ids,"a"\n')
                cached([main, base, growing])
                growing = self.obj('grow', '.globl tx\ntx: ret\n.section ids,"a"\n.long 10,20,30\n')
                for elf in [cached([main, base, growing]), self.linked(flavor, [main, base, growing], flags)]:
                    self.assertEqual(elf.section_bytes(elf.sections['ids']), bytes.fromhex('050000000a000000140000001e000000'))
                script = self.script('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } '
                                     '.data : { *(.data*) } .keepme (NOLOAD) : { *(.keepme) } after = .; }')
                root = self.obj('nroot', '.globl _start\n_start: ret\n.data\n.quad nv,after\n')
                obj = self.obj('noload', '.section .keepme,"aw",@progbits\n.globl nv\nnv: .long 1\n')
                cached([root, obj], ['-T', script])
                obj = self.obj('noload', '.section .keepme,"aw",@progbits\n.globl nv\nnv: .long 1,2,3,4,5,6,7,8\n')
                for elf in [cached([root, obj], ['-T', script]), self.linked(flavor, [root, obj], [*flags, '-T', script])]:
                    symbols = elf.symbols()
                    self.assertEqual(symbols['after'][0] - symbols['nv'][0], 32)

    def test_f1366_raw_noload_restores_pre_description_dot(self):
        obj = self.obj('raw', '.globl _start\n.text\n_start: .byte 0xa1\n.data\n.long 0x7e675849\n'
                       '.bss\n.zero 16\n.section .nb,"a"\n.quad 5\n')
        for kind, address, selector in [('NOLOAD', '0x100000', '.bss'), ('NOLOAD', 'ALIGN(32)', '.bss'),
                                        ('INFO', '', '.nb'), ('COPY', '', '.nb')]:
            script = self.script('SECTIONS { .text 0x1000 : { *(.text) } .i ' + address +
                                 ' (' + kind + ') : { *(' + selector + ') } .data : { *(.data) } }')
            for raw in ['binary', 'ihex', 'srec']:
                images = []
                for reference in [True, False]:
                    result, path = self.link('bald', [obj], ['-T', script, '--oformat=' + raw], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = path.read_bytes()
                    if raw == 'srec':
                        # S0 includes the output filename, shared by both links.
                        data = b'\n'.join(data.splitlines()[1:])
                    images.append(data)
                self.assertEqual(images[0], images[1], (kind, address, raw))

    def test_f1367_attribute_region_does_not_inherit_at_region(self):
        obj = self.obj('memory', '.globl _start\n_start: ret\n.data\n.byte 1\n.section .d2,"aw"\n.byte 2\n'
                       '.section .d3,"aw"\n.p2align 5\n.long 4\n')
        for middle in ['', '.o2 : { *(.d2) } > RAM']:
            script = self.script('MEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 64K '
                                 'RAM (rw!x) : ORIGIN = 0x40000, LENGTH = 64K } SECTIONS { '
                                 '.text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> ROM '
                                 + middle + ' .d3 : { *(.d3) } ld3 = LOADADDR(.d3); }')
            for flavor in ['bald', 'ld.lld']:
                expected = self.linked(flavor, [obj], ['-T', script], reference=True)
                for warm in [False, True, True]:
                    actual = self.linked(flavor, [obj], ['-T', script], warm)
                    self.assertEqual(actual.symbols()['ld3'][0], expected.symbols()['ld3'][0])
                    if flavor == 'bald':
                        self.assertEqual(actual.symbols()['ld3'][0], actual.sections['.d3'][3])

    def test_f1368_lld_checks_equal_start_overlaps(self):
        obj = self.obj('overlap', '.globl _start\n_start: ret\n.data\n.quad 1,2\n.bss\n.zero 32\n')
        script = self.script('SECTIONS { .text 0x10000 : { *(.text) } '
                             '.data 0x50000 : { *(.data) } .bss 0x50000 : { *(.bss) } }')
        for flags in [['-T', script], ['--section-start=.data=0x50000', '--section-start=.bss=0x50000']]:
            for flavor in (['bald', 'ld.lld'] if '-T' in flags else ['ld.lld']):
                for reference in [True, False]:
                    result, _ = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'bald', result.stderr)
                    if '-T' in flags:
                        result, _ = self.link(flavor, [obj], [*flags, '--no-check-sections'], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
        script = self.script('SECTIONS { .text 0x10000 : { *(.text) } '
                             'OVERLAY 0x50000 : AT(0x70000) { .data { *(.data) } .bss { *(.bss) } } }')
        self.linked('ld.lld', [obj], ['-T', script])

    def test_f1369_lld_load_region_receives_current_vma_padding(self):
        obj = self.obj('padding', '.globl _start\n_start: ret\n.section .d1,"aw"\n.byte 1\n'
                       '.data\n.p2align 3\n.quad 1\n')
        for previous in ['', 'AT> OTHER', 'AT> ROM']:
            script = self.script('MEMORY { ROM (rx) : ORIGIN = 0x1000, LENGTH = 64K '
                                 'OTHER (rx) : ORIGIN = 0x8000, LENGTH = 64K '
                                 'RAM (rw) : ORIGIN = 0x20000, LENGTH = 64K } SECTIONS { '
                                 '.text : { *(.text) . = ALIGN(8); } > ROM .a : { *(.d1) } > RAM '
                                 + previous + ' .data : { *(.data) } > RAM AT> ROM sidata = LOADADDR(.data); }')
            for flavor in ['bald', 'ld.lld']:
                expected = self.linked(flavor, [obj], ['-T', script], reference=True)
                for warm in [False, True, True]:
                    actual = self.linked(flavor, [obj], ['-T', script], warm)
                    comparison = (self.linked(flavor, [obj], ['--incremental', '-T', script], output='fresh/out') if warm else expected)
                    self.assertEqual(actual.symbols()['sidata'][0], comparison.symbols()['sidata'][0], (flavor, previous, warm))

    def test_f1373_shared_comdat_keeps_procedures_and_lines(self):
        (self.root / 'common.h').write_text('inline int shared_inline(int x){return x*3+1;}')
        for name, source in [('a', '#include "common.h"\nint fa(int x){return shared_inline(x)+2;}'),
                             ('b', '#include "common.h"\nint fb(int x){return shared_inline(x)+5;}'),
                             ('main', 'int fa(int); int fb(int); extern "C" int mainCRTStartup(){return fa(1)+fb(2);}')]:
            (self.root / (name + '.cpp')).write_text(source)
            self.checked(['clang++', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0',
                          '-c', name + '.cpp', '-o', name + '.obj'])
        flags = ['/nologo', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console', '/debug',
                 '/incremental', '/pdb:' + str(self.root / 'k.pdb')]
        for changed in [False, True, True]:
            if changed:
                (self.root / 'a.cpp').write_text('int fa(int x){return x+2;}')
                self.checked(['clang++', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0',
                              '-c', 'a.cpp', '-o', 'a.obj'])
            result, _ = self.link('lld-link', ['main.obj', 'a.obj', 'b.obj'], flags, output='k.exe', warm=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            symbols = self.checked(['llvm-pdbutil', 'dump', '-symbols', 'k.pdb'])
            self.assertIn(b'shared_inline', symbols)
            self.assertIn(b'S_GPROC32', symbols)
            lines = self.checked(['llvm-pdbutil', 'dump', '-l', 'k.pdb'])
            self.assertIn(b'common.h', lines)

    def test_f1370_insert_before_bss_keeps_edata_before_insert(self):
        obj = self.obj('edata', '.globl _start\n_start: ret\n.data\n.quad 1,edata\n'
                       '.section .x2,"aw"\n.quad 2\n.bss\n.zero 8\n')
        for relation in ['BEFORE .bss', 'AFTER .data']:
            script = self.script('SECTIONS { snapshot = _edata; .ins : { *(.x2) } } INSERT ' + relation + ';')
            expected = self.linked('bald', [obj], ['-T', script], reference=True)
            for warm in [False, True, True]:
                actual = self.linked('bald', [obj], ['-T', script], warm)
                for name in ['_edata', 'edata', '__bss_start', 'snapshot']:
                    self.assertEqual(actual.symbols()[name][0], expected.symbols()[name][0], (relation, name, warm))

    def test_f1371_insert_leading_symbols_see_default_alignment(self):
        obj = self.obj('leading', '.globl _start\n_start: ret\n.section .rodata,"a"\n.long 1\n'
                       '.data\n.quad 1\n.section .x2,"aw"\n.p2align 4\n.quad 2\n'
                       '.section .x3,"ax"\n.byte 0xc3\n')
        for anchor, section, selector in [('.text', '.mya', '.x3'), ('.data', '.myb', '.x2')]:
            for advance in ['', '. = ALIGN(64);']:
                script = self.script('SECTIONS { begin = .; ' + advance + section + ' : { *(' + selector + ') } end = .; } INSERT BEFORE ' + anchor + ';')
                for options in [[], ['-z', 'noseparate-code']]:
                    expected = self.linked('bald', [obj], [*options, '-T', script], reference=True)
                    actual = self.linked('bald', [obj], [*options, '-T', script])
                    for name in ['begin', 'end']:
                        self.assertEqual(actual.symbols()[name][0], expected.symbols()[name][0], (anchor, advance, name, options))
                    self.assertEqual(actual.sections[section][3], expected.sections[section][3])

    def test_f1372_local_weak_aliases_share_the_selected_body(self):
        library = self.root / 'libSystem.tbd'
        library.write_text("--- !tapi-tbd-v3\narchs: [ arm64, x86_64 ]\nplatform: macosx\ninstall-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - archs: [ arm64, x86_64 ]\n    symbols: [ dyld_stub_binder ]\n...\n")
        for arch, target in [('arm64', 'arm64-apple-macos11'), ('x86_64', 'x86_64-apple-macos11')]:
            body1 = 'mov w0,#1\nret' if arch == 'arm64' else 'movl $1,%eax\nret'
            body2 = 'nop\nmov w0,#2\nret' if arch == 'arm64' else 'nop\nmovl $2,%eax\nret'
            for label in ['_wloc', 'l_wloc']:
                call = ('bl ' + label + '\nb _w') if arch == 'arm64' else ('call ' + label + '\njmp _w')
                a = self.obj('wa', '.text\n.globl _w\n.weak_definition _w\n_w:\n' + label + ':\n.cfi_startproc\n' + body1 +
                             '\n.cfi_endproc\n.globl _main\n_main: ' + call + '\n.data\n.globl _ptr\n_ptr: .quad ' + label + '\n.subsections_via_symbols\n', target)
                for strong in [False, True]:
                    b = self.obj('wb', '.text\n.globl _w\n' + ('' if strong else '.weak_definition _w\n') + '_w:\n.cfi_startproc\n' + body2 + '\n.cfi_endproc\n.subsections_via_symbols\n', target)
                    for gc in [[], ['-dead_strip']]:
                        flags = ['-arch', arch, '-platform_version', 'macos', '11.0', '11.0', '-u', '_ptr', *gc]
                        for reference in [True, False]:
                            result, image = self.link('ld64.lld', [b, a, library], flags, reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            parsed = macho(image)
                            names = parsed['symbols']
                            winner = names['_w'][3]
                            if label in names:
                                self.assertEqual(names[label][3], winner)
                            data = parsed['sections'][('__DATA', '__data')]
                            self.assertEqual(struct.unpack_from('<Q', data[3], names['_ptr'][3] - data[0])[0], winner)
                            text = parsed['sections'][('__TEXT', '__text')]
                            offset = names['_main'][3] - text[0]
                            if arch == 'arm64':
                                opcode = struct.unpack_from('<I', text[3], offset)[0]
                                displacement = (opcode & 0x3ffffff) << 2
                                if displacement & (1 << 27): displacement -= 1 << 28
                                branch = names['_main'][3] + displacement
                            else:
                                branch = names['_main'][3] + 5 + struct.unpack_from('<i', text[3], offset + 1)[0]
                            self.assertEqual(branch, winner)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
