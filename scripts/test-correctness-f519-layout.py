#!/usr/bin/env python3
"""F519–F549: script layout and partial-link reference regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Layout(Audit):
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
