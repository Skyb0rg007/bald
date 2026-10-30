#!/usr/bin/env python3
"""Frozen backlog 401–450: driver and ELF layout reference regressions."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf


class Layout(Audit):
    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return ['-T', path]

    def test_f1019_header_only_load_keeps_its_own_lma(self):
        obj = self.obj('input', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        flags = self.script('PHDRS { hdr PT_LOAD FILEHDR PHDRS; text PT_LOAD; data PT_LOAD; } '
                            'SECTIONS { . = 0x800000 + SIZEOF_HEADERS; '
                            '.text : AT(0x900000) { *(.text) } :text '
                            '.data 0xa00000 : AT(0xb00000) { *(.data) } :data }')
        for reference in [True, False]:
            result, image = self.link('ld.lld', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            header = [p for p in elf(image)['programs'] if p[0] == 1][0]
            self.assertEqual(header[3:5], (0x800000, 0x800000))

    def test_f1027_and_f467_legacy_lists_and_typed_arrays_are_relro(self):
        for flavor, suffix in [('bald', '.section .ctors,"aw"\n.quad -1\n.section .dtors,"aw"\n.quad -1\n.section .jcr,"aw"\n.quad 0\n'),
                                ('ld.lld', '.section myinit,"aw",@init_array\n.quad _start\n')]:
            obj = self.obj('crtbegin' if flavor == 'bald' else 'array', '.globl _start\n_start: ret\n.data\n.quad 3\n' + suffix)
            names = ['.ctors', '.dtors', '.jcr'] if flavor == 'bald' else ['myinit']
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = elf(image)
                relro = [p for p in parsed['programs'] if p[0] == 0x6474e552]
                self.assertTrue(relro)
                for name in names:
                    section = parsed['sections'][name][0]
                    self.assertTrue(any(p[3] <= section[3] and section[3] + section[5] <= p[3] + p[6] for p in relro), name)

    def test_f463_default_constructor_priorities_keep_input_order(self):
        first = self.obj('first', '.globl _start\n_start: ret\n.section .init_array,"aw"\n.quad 0x1111\n')
        second = self.obj('second', '.section .ctors,"aw"\n.quad 0x2222\n')
        for objects in [[first, second], [second, first]]:
            expected = [0x1111, 0x2222] if objects[0] == first else [0x2222, 0x1111]
            for reference in [True, False]:
                result, image = self.link('bald', objects, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(list(struct.unpack('<2Q', elf(image)['sections']['.init_array'][1])), expected)

    def test_f467_orphan_ranking_uses_array_type_and_exact_relro_names(self):
        obj = self.obj('orphan', '.globl _start\n_start: ret\n.data\n.byte 1\n.section .init_array,"aw",@init_array\n.quad 0\n.section .mydata,"aw"\n.byte 2\n')
        flags = self.script('SECTIONS { . = 0x10000; .text : { *(.text) } . = ALIGN(0x1000); '
                            '.data : { *(.data) } .myinit : { *(.init_array) } .end : { BYTE(1) } }')
        for reference in [True, False]:
            result, image = self.link('ld.lld', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            sections = elf(image)['sections']
            self.assertLess(sections['.mydata'][0][3], sections['.myinit'][0][3])

    def test_f1029_thunks_fit_before_a_gap_inside_one_output_section(self):
        obj = self.obj('gap', '.section .text.01,"ax"\n.globl _start\n_start: bl far\nmov x8, #93\nsvc #0\n.section .text.02,"ax"\n.globl far\nfar: mov w0, #42\nret\n', target='aarch64-linux-gnu')
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text.01) . += 0x8000000; *(.text.02) } }')
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [obj], flags)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertGreater(elf(image)['sections']['.text'][0][5], 0x8000000)

    def test_f1020_unclaimed_lazy_bitcode_is_ignored_in_gnu_mode(self):
        obj = self.obj('plain', '.globl _start\n_start: ret\n')
        fake = self.root / 'unclaimed.o'
        fake.write_bytes(b'BC\xc0\xde\n')
        archive = self.root / 'libunclaimed.a'
        self.checked(['ar', 'rc', archive, fake])
        plugin = self.checked(['cc', '-print-file-name=liblto_plugin.so']).decode().strip()
        result, _ = self.link('bald', [obj, archive], ['-plugin', plugin])
        self.assertEqual(result.returncode, 0, result.stderr)
        result, _ = self.link('ld.lld', [obj, archive])
        self.assertNotEqual(result.returncode, 0)

    def test_f464_gnu_strips_all_but_symbols_required_by_retained_relocations(self):
        obj = self.obj('stripped', '.globl _start,target,unneeded\n_start: call target\nret\ntarget: ret\nunneeded: ret\n.data\n.quad target\n')
        from correctness_elf_facts import elf as facts
        for reference in [True, False]:
            result, image = self.link('bald', [obj], ['-s', '--emit-relocs'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed = facts(image)
            self.assertIn('target', parsed['symbols'])
            self.assertNotIn('unneeded', parsed['symbols'])
            for relocation in parsed['relocations']:
                if relocation['type'] not in (2, 4):
                    continue
                source = parsed['sections'][relocation['source_section']]
                at = relocation['offset'] - source['address']
                actual = struct.unpack_from('<i', bytes.fromhex(source['bytes_hex']), at)[0]
                expected = relocation['symbol']['value'] + relocation['addend'] - relocation['offset']
                self.assertEqual(actual, expected)

    def test_f1028_explicit_init_fini_are_partial_gc_roots(self):
        obj = self.obj('roots', '.globl foo,bar\n.section .text.foo,"ax"\nfoo: ret\n.section .text.bar,"ax"\nbar: ret\n')
        for option in ['--init=bar', '--fini=bar']:
            for flavor in ['bald', 'ld.lld']:
                result, image = self.link(flavor, [obj], ['-r', '--gc-sections', option])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('.text.bar', elf(image)['sections'])
                self.assertNotIn('.text.foo', elf(image)['sections'])

    def test_f1034_interpreter_requires_an_explicit_lld_option(self):
        provider = self.obj('provider', '.globl imported\nimported: ret\n')
        result, library = self.link('ld.lld', [provider], ['-shared'], output='libprovider.so', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        obj = self.obj('consumer', '.globl _start\n_start: call imported\n')
        for flags in [[], ['-pie']]:
            for reference in [True, False]:
                result, image = self.link('ld.lld', [obj, library], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn('.interp', elf(image)['sections'])
                self.assertFalse(any(p[0] == 3 for p in elf(image)['programs']))
            for reference in [True, False]:
                result, image = self.link('ld.lld', [obj, library], [*flags, '--dynamic-linker=/custom/loader'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(elf(image)['sections']['.interp'][1], b'/custom/loader\0')

    def test_f468_data_segment_align_uses_the_page_start(self):
        obj = self.obj('dsa', '.globl _start\n_start: ret\n.space 0x1234\n.section .data.rel.ro,"aw"\n.space 0x123\n.section .got,"aw"\n.quad 0\n.data\n.space 0x50\n.bss\n.space 0x2000\n')
        flags = self.script('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } '
                            '. = DATA_SEGMENT_ALIGN(CONSTANT(MAXPAGESIZE), CONSTANT(COMMONPAGESIZE)); '
                            '.data.rel.ro : { *(.data.rel.ro) } .got : { *(.got) } '
                            '. = DATA_SEGMENT_RELRO_END(0, .); .data : { *(.data) } .bss : { *(.bss) } '
                            '. = DATA_SEGMENT_END(.); }')
        for policy in ['relro', 'norelro']:
            addresses = []
            for reference in [True, False]:
                result, image = self.link('ld.lld', [obj], [*flags, '-z', policy], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                addresses.append(elf(image)['sections']['.data.rel.ro'][0][3])
            self.assertEqual(addresses[0], addresses[1])
            self.assertEqual(addresses[1] % 4096, 0)


if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
