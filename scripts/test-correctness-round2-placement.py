#!/usr/bin/env python3
"""F920/F936/F938/F943/F944/F960: script placement and discarded dependencies."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Placement(Audit):
    def test_f920_merged_arm_index_uses_its_synthetic_name(self):
        obj = self.obj('arm', '.syntax unified\n.section .text.a,"ax",%progbits\n.globl _start\n.type _start,%function\n_start:\n.fnstart\nbx lr\n.cantunwind\n.fnend\n', 'armv7a-none-eabi')
        script = self.root / 'script'
        script.write_text('SECTIONS { .text : { *(.text*) } .exceptions : { __exidx_start = .; *(.ARM.exidx); __exidx_end = .; } }')
        for reference in [True, False]:
            result, output = self.link('ld.lld', [obj], ['-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            section = elf(output)['sections']['.exceptions'][0]
            self.assertEqual(section[1], 0x70000001)
            self.assertGreaterEqual(section[5], 8)
            self.assertNotIn('.ARM.exidx', elf(output)['sections'])

    def test_f936_transitive_link_order_discard(self):
        obj = self.obj('chain', '.section .foo,"a"\n.quad 0\n.section .moo,"ao",@progbits,.zed\n.quad 0\n.section .bar,"ao",@progbits,.foo\n.quad 0\n.section .zed,"ao",@progbits,.foo\n.quad 0\n.text\n.globl _start\n_start: ret\n', flags=['-fno-integrated-as'])
        script = self.root / 'script'; script.write_text('SECTIONS { /DISCARD/ : { *(.foo) } }')
        for flavor in ['bald', 'ld.lld']:
            result, output = self.link(flavor, [obj], ['-T', script])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(set(['.foo', '.bar', '.zed', '.moo']) & elf(output)['sections'].keys())

    def test_f938_implicit_assignments_keep_default_section_sorting(self):
        obj = self.obj('sort', '.text\n.globl _start\n_start: ret\n.section .data.c,"aw"\n.byte 3\n.section .data.a,"aw"\n.byte 1\n.section .data.b,"aw"\n.byte 2\n')
        script = self.root / 'implicit'; script.write_text('extra = 7;')
        for flavor in ['bald', 'ld.lld']:
            default = None
            for implicit in [False, True]:
                with self.subTest(flavor=flavor, implicit=implicit):
                    facts = []
                    for reference in [True, False]:
                        result, output = self.link(flavor, [*([script] if implicit else []), obj],
                                                   ['--sort-section=name'], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        facts.append(elf(output)['sections']['.data'][1])
                    self.assertEqual(*facts)
                    if default is None:
                        default = facts[0]
                    self.assertEqual(facts[0], default)
            # LLD leaves orphan inputs alone; explicit descriptions take the sort.
            if flavor == 'ld.lld':
                script.write_text('extra = 7; SECTIONS { .text : { *(.text) } .data : { *(.data.*) } }')
                for reference in [True, False]:
                    result, output = self.link(flavor, [script, obj], ['--sort-section=name'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(elf(output)['sections']['.data'][1], bytes([1, 2, 3]))
            script.write_text('extra = 7;')

    def test_f944_empty_symbol_donor_contributes_no_symbols(self):
        source = self.root / 'dummy.s'; source.write_text('.section .note.GNU-stack,"",@progbits\n')
        donor = source.with_suffix('.o'); self.checked(['as', source, '-o', donor])
        self.assertNotIn('.symtab', elf(donor)['sections'])
        obj = self.obj('entry', '.globl _start\n_start: ret\n')
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, [obj], ['--just-symbols=' + str(donor)])
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_f960_explicit_dependency_of_discarded_anchor(self):
        obj = self.obj('dependent', '.text\n.globl _start\n_start: ret\n.section .gone,"ax"\nret\n.section .dep,"ao",@progbits,.gone\n.quad 0\n')
        script = self.root / 'script'
        for before in [True, False]:
            keep, discard = '.metadata : { KEEP(*(.dep)) }', '/DISCARD/ : { *(.gone) }'
            script.write_text('SECTIONS { .text : { *(.text) } ' + (' '.join([keep, discard]) if before else ' '.join([discard, keep])) + ' }')
            for flavor in ['bald', 'ld.lld']:
                results = []
                for reference in [True, False]:
                    result, _ = self.link(flavor, [obj], ['-T', script], reference=reference)
                    results.append(result.returncode == 0)
                self.assertEqual(*results, (before, flavor))

    def test_f943_discarded_interpreter_has_no_program_headers(self):
        library = self.obj('library', '.data\n.globl bar\nbar: .quad 0\n')
        self.checked(['ld', '-shared', library, '-o', 'libbar.so'])
        obj = self.obj('entry', '.text\n.globl foo\nfoo: ret\n.data\n.quad bar\n')
        script = self.root / 'script'
        script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } /DISCARD/ : { *(.interp) } }')
        for flavor in ['bald', 'ld.lld']:
            result, output = self.link(flavor, [obj, self.root / 'libbar.so'], ['-e', 'foo', '-T', script, '--dynamic-linker=/test/loader'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('.interp', elf(output)['sections'])
            self.assertFalse([p for p in elf(output)['programs'] if p[0] == 3 or flavor == 'bald' and p[0] == 6])

    def test_f933_command_roots_take_up_provide_definitions(self):
        obj = self.obj('provide', '.text\nnop\n.globl target\ntarget: ret\n')
        script = self.root / 'script'
        for flavor in ['bald', 'ld.lld']:
            for flags in [['-u', 'provided']] + ([['--require-defined=provided'], ['-e', 'provided']] if flavor == 'bald' else []):
                script.write_text('PROVIDE(provided = target); SECTIONS { . = 0x10000; .text : { *(.text) } }')
                result, output = self.link(flavor, [obj], ['-T', script, *flags])
                self.assertEqual(result.returncode, 0, result.stderr)
                symbols = self.checked(['nm', output])
                self.assertRegex(symbols.decode(), r'0000000000010001 [Tt] provided')
        script.write_text('PROVIDE(provided = target); ENTRY(provided) SECTIONS { . = 0x10000; .text : { *(.text) } }')
        result, output = self.link('bald', [obj], ['-T', script])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(int.from_bytes(output.read_bytes()[24:32], 'little'), 0x10001)

    def test_f934_script_defined_markers_keep_gnu_sections(self):
        obj = self.obj('marker', '.section scnfoo,"aw",@progbits\n.quad 7\n.text\n.globl _start\n_start: mov __start_scnfoo(%rip),%rax; ret\n')
        script = self.root / 'script'
        script.write_text('ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text) } PROVIDE(__start_scnfoo = .); scnfoo : { *(scnfoo) } PROVIDE(__stop_scnfoo = .); }')
        for flavor in ['bald', 'ld.lld']:
            results = []
            for reference in [True, False]:
                result, output = self.link(flavor, [obj], ['--gc-sections', '-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                results.append('scnfoo' in elf(output)['sections'])
            self.assertEqual(*results, flavor)


if __name__ == '__main__':
    Placement.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
