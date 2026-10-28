#!/usr/bin/env python3
"""F519–F549: script layout and partial-link reference regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Layout(Audit):
    def test_f538_lld_alignment_operands_require_powers_of_two(self):
        obj = self.obj('operands', '.globl _start\n_start: ret\n.section .tt,"a"\n.byte 1\n')
        for value in [0, 1, 3, 4, 6, 16]:
            for statement in [f'.tt : SUBALIGN({value}) {{ *(.tt) }}',
                              f'.tt : {{ . = ALIGN({value}); *(.tt) }}',
                              f'.tt : {{ symbol = ALIGN(., {value}); *(.tt) }}',
                              f'symbol = ALIGN(0x10001, {value}); .tt : {{ *(.tt) }}']:
                script = self.root / 'operands.ld'
                script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } ' + statement + ' }')
                for flavor in ['bald', 'ld.lld']:
                    expected = flavor == 'bald' or value in [0, 1, 4, 16]
                    for reference in [True, False]:
                        result, _ = self.link(flavor, [obj], ['-T', script], reference=reference)
                        self.assertEqual(result.returncode == 0, expected,
                                         (flavor, value, statement, result.stderr))

    def test_f536_empty_declared_segments_have_lld_read_permission(self):
        obj = self.obj('headers', '.globl _start\n_start: ret\n')
        script = self.root / 'headers.ld'
        script.write_text('PHDRS { text PT_LOAD; stack PT_GNU_STACK; note PT_NOTE; custom 0x70000042; } '
                          'SECTIONS { .text 0x400000 : { *(.text) } :text }')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                for phdr in elf(image)['programs']:
                    if phdr[0] in [0x6474e551, 4, 0x70000042]:
                        self.assertEqual(phdr[1], 4 if flavor == 'ld.lld' else 0)

    def test_f537_gnu_subalign_preserves_natural_output_alignment(self):
        obj = self.obj('align', '.globl _start\n_start: ret\n.section .tt.a,"a"\n.balign 16\n.byte 1\n'
                       '.section .tt.b,"a"\n.balign 8\n.byte 2\n')
        for value in [0, 1, 3, 4]:
            for flavor in ['bald', 'ld.lld']:
                script = self.root / 'align.ld'
                script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
                                  f'.tt : SUBALIGN({value}) {{ *(.tt.*) }} }}')
                expected = None
                for reference in [True, False]:
                    result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
                    if reference and result.returncode:
                        expected = 'rejected'
                    if expected == 'rejected':
                        self.assertNotEqual(result.returncode, 0, (flavor, value, result.stderr))
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    section, payload = elf(image)['sections']['.tt']
                    actual = (section[3], section[8], payload)
                    if reference:
                        expected = actual
                        if flavor == 'bald':
                            self.assertEqual(section[3:4] + section[8:9], (0x10010, 16))
                    self.assertEqual(actual, expected, (flavor, value))

    def test_f548_uncovered_explicit_phdr_is_gnu_error_or_lld_notional_address(self):
        obj = self.obj('phdr', '.globl _start\n_start: ret\n')
        for covered in [False, True]:
            script = self.root / 'phdr.ld'
            script.write_text('PHDRS { hdr PT_PHDR PHDRS; text PT_LOAD' +
                              (' FILEHDR PHDRS' if covered else '') + '; } '
                              'SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text }')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
                    self.assertEqual(result.returncode == 0, covered or flavor == 'ld.lld', result.stderr)
                    if result.returncode:
                        self.assertIn(b'PHDR segment not covered', result.stderr)
                    else:
                        programs = elf(image)['programs']
                        phdr = next(p for p in programs if p[0] == 6)
                        load = next(p for p in programs if p[0] == 1)
                        self.assertEqual(phdr[3:5], (load[3] - load[2] + 64,) * 2)

    def test_f549_lld_omits_implicit_phdr_when_interpreter_headers_do_not_fit(self):
        obj = self.obj('interp', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        script = self.root / 'interp.ld'
        script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } }')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['-pie', '-T', script, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2'], reference=reference)
                self.assertEqual(result.returncode == 0, flavor == 'ld.lld', result.stderr)
                if result.returncode == 0:
                    programs = elf(image)['programs']
                    self.assertFalse(any(p[0] == 6 for p in programs))
                    self.assertTrue(any(p[0] == 3 for p in programs))

    def test_f525_script_discard_suppresses_generated_unwind_header(self):
        obj = self.obj('unwind', '.globl _start\n_start: .cfi_startproc\nret\n.cfi_endproc\n')
        for pattern in ['.eh_frame_hdr', '.eh_frame*']:
            script = self.root / 'layout.ld'
            script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
                              '/DISCARD/ : { *(' + pattern + ') } }')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, image = self.link(flavor, [obj], ['--eh-frame-hdr', '-T', script], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    parsed = elf(image)
                    self.assertNotIn('.eh_frame_hdr', parsed['sections'])
                    self.assertFalse(any(p[0] == 0x6474e550 for p in parsed['programs']))

    def test_f527_partial_link_refuses_index_and_folding_but_accepts_none(self):
        obj = self.obj('partial', '.globl _start\n_start: ret\n')
        for option in ['--gdb-index', '--icf=all', '--icf=safe', '--icf=none']:
            for reference in [True, False]:
                result, _ = self.link('ld.lld', [obj], ['-r', option], reference=reference)
                self.assertEqual(result.returncode == 0, option == '--icf=none', result.stderr)
                if result.returncode:
                    self.assertIn(b'-r and', result.stderr)

    def test_f545_tls_bss_advances_only_lld_memory_cursor(self):
        for target in ['x86_64-linux-gnu', 'aarch64-linux-gnu']:
            obj = self.obj('tls', '.globl _start\n_start: ret\n.data\n.quad 1\n'
                           '.section .tdata,"awT",@progbits\n.quad 2\n'
                           '.section .tbss,"awT",@nobits\n.space 16\n'
                           '.section .after,"aw",@progbits\n.byte 3\n', target=target)
            for memory in [True, False]:
                script = self.root / 'tls.ld'
                region = ' >ram' if memory else ''
                script.write_text(('MEMORY { ram : ORIGIN = 0x20000000, LENGTH = 64K flash : ORIGIN = 0x10000, LENGTH = 4K } ' if memory else '') +
                                  'SECTIONS { .text 0x10000 : { *(.text) }' + (' >flash' if memory else '') + ' . = 0x20000000; ' +
                                  ' '.join(name + ' : { *(' + name + ') }' + region
                                           for name in ['.data', '.tdata', '.tbss', '.after']) + ' }')
                for flavor in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
                        # The host GNU linker only supports its native target.
                        if reference and flavor == 'bald' and target.startswith('aarch64'):
                            continue
                        self.assertEqual(result.returncode, 0, result.stderr)
                        sections = elf(image)['sections']
                        expected = 0x20000020 if memory and flavor == 'ld.lld' else 0x20000010
                        self.assertEqual(sections['.after'][0][3], expected)


if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
