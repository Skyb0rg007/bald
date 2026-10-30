#!/usr/bin/env python3
"""Retained binary regressions for correctness backlog F1480--F1487."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from correctness_elf_support import Elf


class Repairs(Audit):
    def linked(self, flavor, objects, flags=()):
        result, path = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(path)

    def test_f1486_truncated_words(self):
        for arch in ['riscv64', 'loongarch64']:
            obj = self.obj(arch, '.globl _start\n_start: ret\n.data\n.word far\n.word far+4\n', arch + '-linux-gnu')
            for flavor in ['bald', 'ld.lld']:
                for value in [0x100001000, 0x1fffffffc, 0x200000000, 0xffffffffffffffff]:
                    image = self.linked(flavor, [obj], ['--defsym', f'far={value:#x}'])
                    self.assertEqual(image.section_bytes(image.sections['.data']),
                                     struct.pack('<II', value & 0xffffffff, (value + 4) & 0xffffffff))

    def test_f1480_removing_gnu_list_entries(self):
        for table in ['.ctors', '.ctors.12345', '.dtors', '.dtors.12345']:
            for removal in ['gone', 'shrunk']:
                main = self.obj('main', '.text\n.globl main\nmain: ret\n', 'x86_64-w64-windows-gnu')
                fixed = self.obj('fixed', f'.text\n.globl cb\ncb: ret\n.section {table},"dw"\n.quad cb\n', 'x86_64-w64-windows-gnu')
                source = f'.text\n.globl ca\nca: ret\n.section {table},"dw"\n.quad ca,ca\n'
                edit = self.obj('edit', source, 'x86_64-w64-windows-gnu')
                flags = ['-m', 'i386pep', '--entry', 'main', '--subsystem', 'console']
                first, _ = self.link('bald', [main,edit,fixed], flags, warm=True)
                self.assertEqual(first.returncode, 0, first.stderr.decode())
                source = '.text\n.globl ca\nca: nop\nret\n'
                if removal == 'shrunk':
                    source += f'.section {table},"dw"\n.quad ca\n'
                self.obj('edit', source, 'x86_64-w64-windows-gnu')
                self.compare('bald', [main,edit,fixed], flags)

    def test_f1481_hoisted_tls_destination(self):
        for arch, endian in [('powerpc64', '>'), ('powerpc64le', '<')]:
            for model in ['gd', 'ld']:
                for prefixed in ([False, True] if arch == 'powerpc64le' else [False]):
                    form = 'tlsgd' if model == 'gd' else 'tlsld'
                    for reg in [3, 27, 31]:
                        setup = (f'paddi {reg},0,tv@got@{form}@pcrel,1\n' if prefixed else
                                 f'addis {reg},2,tv@got@{form}@ha\naddi {reg},{reg},tv@got@{form}@l\n')
                        obj = self.obj('tls', '.text\n.globl _start\n_start:\n' + setup +
                            f'mr 3,{reg}\nbl __tls_get_addr(tv@{form})\nnop\nblr\n.section .tdata,"awT",@progbits\n.globl tv\ntv: .long 5\n', arch + '-linux-gnu', ['-mcpu=power10'])
                        for flavor in ['bald', 'ld.lld']:
                            image = self.linked(flavor, [obj], ['-static'])
                            words = image.section_bytes(image.sections['.text'])
                            word = struct.unpack_from(endian + 'I', words, 4)[0]
                            self.assertEqual((word >> 21) & 31, reg if flavor == 'bald' else 3)

                    if model == 'gd':
                        definition = self.obj('definition', '.section .tdata,"awT",@progbits\n.globl tv\n.type tv,@tls_object\ntv: .long 5\n', arch + '-linux-gnu')
                        status, dso = self.link('bald', [definition], ['-shared'], output='libtls.so')
                        self.assertEqual(status.returncode, 0, status.stderr.decode())
                        obj = self.obj('import', '.text\n.globl _start\n_start:\n' + setup +
                            f'mr 3,{reg}\nbl __tls_get_addr(tv@tlsgd)\nnop\nblr\n', arch + '-linux-gnu', ['-mcpu=power10'])
                        for flavor in ['bald', 'ld.lld']:
                            image = self.linked(flavor, [obj, dso])
                            word = struct.unpack_from(endian + 'I', image.section_bytes(image.sections['.text']), 4)[0]
                            self.assertEqual((word >> 21) & 31, reg if flavor == 'bald' else 3)

    def test_f1482_overlapping_loh(self):
        for hints in ['.loh AdrpAdrp L1,L3\n.loh AdrpLdr L1,L2\n.loh AdrpLdr L3,L4\n',
                      '.loh AdrpLdr L1,L2\n.loh AdrpLdr L3,L4\n.loh AdrpAdrp L1,L3\n']:
            obj = self.obj('loh', '.text\n.globl _main\n_main:\nL1: adrp x16,_a@PAGE\nmov x5,#1\nL2: ldr x14,[x16,_a@PAGEOFF]\nL3: adrp x16,_b@PAGE\nL4: ldr x15,[x16,_b@PAGEOFF]\nadd x0,x14,x15\nret\n.data\n_a: .quad 40\n_b: .quad 2\n' + hints, 'arm64-apple-macos11')
            result, path = self.link('ld64.lld', [obj], ['-arch', 'arm64', '-platform_version', 'macos', '11', '11', '-static', '-e', '_main'])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            code = macho(path)['sections'][('__TEXT', '__text')][3]
            # Both data loads are PC-relative literals; neither reads stale x16.
            for off in [8, 16]:
                self.assertEqual(struct.unpack_from('<I', code, off)[0] & 0xff000000, 0x58000000)

    def test_f1483_narrow_thumb_place_targets(self):
        obj = self.obj('thumb', '.syntax unified\n.arch armv7-a\n.thumb\n.globl _start\n.thumb_func\n_start: .reloc ., R_ARM_THM_JUMP8, target\n.short 0xd0fe\n.reloc ., R_ARM_THM_JUMP11, target\n.short 0xe7fe\n.globl target\n', 'armv7-linux-gnueabihf')
        for flavor in ['bald', 'ld.lld']:
            image = self.linked(flavor, [obj], ['-Ttext=0x10000', '--defsym', 'target=0x10040'])
            self.assertEqual(image.section_bytes(image.sections['.text']), bytes.fromhex('1ed01de0'))

    def test_f1484_alignment_ties_keep_input_order(self):
        x = self.obj('x', '.section .t.a,"a"\n.byte 1\n')
        y = self.obj('y', '.section .t.b,"a"\n.byte 2\n.section .c.1,"a"\n.byte 3\n.section .t.c,"a"\n.byte 4\n')
        for obj in [x, y]:
            self.checked(['llvm-objcopy', '--remove-section=.text', obj])
        for pattern in ['* SORT_BY_ALIGNMENT(.c.*)', '* SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(.c.*))', 'SORT_NONE(*) SORT_BY_ALIGNMENT(.c.*)']:
            script = self.root / 'sort.ld'
            script.write_text('SECTIONS { .o1 : { *(' + pattern + ') } .rest : { *(*) } }')
            image = self.linked('bald', [x, y], ['-T', script, '-e', '0'])
            self.assertEqual(image.section_bytes(image.sections['.o1']), bytes([1, 2, 3, 4]))

        y = self.obj('y2', '.section .ctors.3,"a",@progbits\n.byte 2\n.section .init_array.5,"a",@progbits\n.byte 3\n')
        z = self.obj('z', '.section .t.b.y,"a"\n.byte 4\n')
        for obj in [y, z]:
            self.checked(['llvm-objcopy', '--remove-section=.text', obj])
        script.write_text('SECTIONS { .o1 : { *(SORT_BY_ALIGNMENT(.t*) *) } .rest : { *(*) } }')
        image = self.linked('bald', [x, y, z], ['-T', script, '-e', '0'])
        self.assertEqual(image.section_bytes(image.sections['.o1']), bytes([1, 2, 3, 4]))

    def test_f1485_demoted_globals_end_file_scope(self):
        for visibility in ['.hidden helper\n', '']:
            a = self.obj('a', '.file "a.c"\n.text\n.globl _start,helper\n' + visibility + '.type helper,@function\n_start: ret\nhelper: ret\n.data\n.quad helper\n')
            b = self.obj('b', '.file "crtstuff.c"\n.text\n.byte 0\n')
            version = self.root / 'local.map'
            version.write_text('{ global: _start; local: *; };')
            for flavor in ['bald', 'ld.lld']:
                for extra in [[], ['--emit-relocs']]:
                    image = self.linked(flavor, [a,b], [*extra, '--version-script', version])
                    table = image.sections['.symtab']
                    strings = image.section_bytes(image.headers[table[6]])
                    filename = None
                    found = False
                    for at in range(table[4], table[4] + table[5], table[9]):
                        name, info, _, _, _, _ = struct.unpack_from('<IBBHQQ', image.data, at)
                        name = image.string(strings, name)
                        if info & 15 == 4:
                            filename = name
                        if name == 'helper':
                            self.assertNotEqual(filename, 'crtstuff.c')
                            found = True
                    self.assertTrue(found)
                    if extra:
                        reloc = image.section_bytes(image.sections['.rela.data'])
                        _, info, _ = struct.unpack_from('<QQq', reloc)
                        at = table[4] + (info >> 32) * table[9]
                        name = struct.unpack_from('<I', image.data, at)[0]
                        self.assertEqual(image.string(strings, name), 'helper')

    def test_f1487_unaligned_thunk_targets(self):
        for arch, source, value in [
            ('powerpc64', '.globl _start\n_start: beq 0,target\nblr\n', '0xfffffffffffffffa'),
            ('powerpc64', '.globl _start\n_start: beq 0,target\nblr\n', '0xfffffffffff00002'),
            ('aarch64', '.globl _start\n_start: b target\n', '0xfffffff'),
            ('aarch64', '.globl _start\n_start: b target\n', '0xffffffe')]:
            obj = self.obj('branch', source, arch + '-linux-gnu')
            image = self.linked('bald', [obj], ['-static', '-Ttext=0x10000', '--defsym', 'target=' + value])
            text = image.section_bytes(image.sections['.text'])
            if arch == 'aarch64':
                self.assertNotIn(struct.pack('<I', 0xd503245f), text)  # not a BTI pad

        # AArch64 normalization must not erase PPC64's tagged r2-save kind.
        source = '.abiversion 2\n.section .text.callee,"ax",@progbits\n.globl callee\n.type callee,@function\ncallee:\n.localentry callee,1\nblr\n.section .text.caller,"ax",@progbits\n.globl _start\n_start: bl callee\nnop\nblr\n.section .got,"aw",@progbits\n.quad .TOC.\n'
        script = self.root / 'far.ld'
        script.write_text('PHDRS { callee PT_LOAD FLAGS(5); caller PT_LOAD FLAGS(5); got PT_LOAD FLAGS(6); } SECTIONS { .text.callee 0x10010000 : { *(.text.callee) } :callee .text.caller 0x20020000 : { *(.text.caller) } :caller .got 0x520020040 : { *(.got) } :got }')
        for arch, endian in [('powerpc64le', '<'), ('powerpc64', '>')]:
            obj = self.obj('far', source, arch + '-linux-gnu')
            image = self.linked('ld.lld', [obj], ['-T', script])
            self.assertIn(struct.pack(endian + 'I', 0xf8410018), image.section_bytes(image.sections['.text.caller']))


if __name__ == '__main__':
    Repairs.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
