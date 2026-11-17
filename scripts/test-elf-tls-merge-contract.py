#!/usr/bin/env python3
"""TLS and ordinary inputs cannot share one output section's storage model."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit


STACK = '.section .note.GNU-stack,"",@progbits\n'


class TlsMerges(Audit):
    def test_cached_valid_output_is_preserved_when_an_edit_changes_the_tls_model(self):
        plain = self.obj('plain', '.section .mixed,"aw",@nobits\n.zero 8\n'
                         '.text\n.globl _start\n_start:ret\n' + STACK)
        for tls in [False, True, False]:
            edited = self.obj('edited', '.section .mixed,"aw' + ('T' if tls else '') +
                              '",@nobits\n.zero 8\n' + STACK)
            self.compare('bald', [plain, edited], ['--personality=gnu'], success=not tls)

    def test_mixed_flags_are_rejected_in_both_orders_and_partial_links(self):
        tls = self.obj('tls', '.section .mixed,"awT",@nobits\n.globl tv\n'
                       '.type tv,@tls_object\ntv:.zero 8\n.size tv,8\n' + STACK)
        plain = self.obj('plain', '.section .mixed,"aw",@nobits\n.globl ordinary\n'
                         '.type ordinary,@object\nordinary:.zero 8\n.size ordinary,8\n'
                         '.text\n.globl _start\n_start:ret\n' + STACK)
        for mode in ['gnu', 'lld']:
            for objects in [[tls, plain], [plain, tls]]:
                for extra in [[], ['-r'], ['--gc-sections', '-u', 'tv', '-u', 'ordinary']]:
                    with self.subTest(mode=mode, first=objects[0].name, extra=extra):
                        _, message = self.compare('bald', objects, [f'--personality={mode}', *extra], success=False)
                        self.assertIn('incompatible section flags', message)

    def test_scripts_validate_the_actual_output_merge(self):
        tls = self.obj('tls', '.section .tls_input,"awT",@nobits\n.globl tv\n'
                       '.type tv,@tls_object\ntv:.zero 8\n' + STACK)
        plain = self.obj('plain', '.section .plain_input,"aw",@nobits\n.globl ordinary\n'
                         'ordinary:.zero 8\n.text\n.globl _start\n_start:ret\n' + STACK)
        script = self.root / 'layout.ld'
        for mode in ['gnu', 'lld']:
            for reverse in [False, True]:
                names = ['.tls_input', '.plain_input'][::(-1 if reverse else 1)]
                script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                  '.mixed : { ' + ' '.join('*(' + n + ')' for n in names) + ' } }')
                _, message = self.compare('bald', [tls, plain], [f'--personality={mode}', '-T', str(script)], success=False)
                self.assertIn('incompatible section flags', message)
            script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                              '.tls : { *(.tls_input) } .plain : { *(.plain_input) } }')
            self.compare('bald', [tls, plain], [f'--personality={mode}', '-T', str(script)])
            script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                              '.plain : { *(.plain_input) } /DISCARD/ : { *(.tls_input) } }')
            self.compare('bald', [tls, plain], [f'--personality={mode}', '-T', str(script)])

    def test_parallel_binning_checks_chunks_and_cross_file_merges(self):
        padding = ''.join(f'.section .data.pad{i},"aw",@progbits\n.byte 0\n' for i in range(8200))
        entry = self.obj('entry', '.text\n.globl _start\n_start:ret\n' + padding + STACK)
        tls = self.obj('tls', '.section .mixed,"awT",@nobits\n.zero 8\n' + STACK)
        plain = self.obj('plain', '.section .mixed,"aw",@nobits\n.zero 8\n' + STACK)
        for objects in [[entry, tls, plain], [entry, plain, tls]]:
            _, message = self.compare('bald', objects, ['--personality=gnu'], success=False)
            self.assertIn('incompatible section flags', message)
        combined = self.obj('combined', '.section .first,"awT",@nobits\n.zero 8\n'
                            '.section .second,"aw",@nobits\n.zero 8\n' + STACK)
        script = self.root / 'chunk.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                          '.mixed : { *(.first .second) } .data : { *(.data*) } }')
        _, message = self.compare('bald', [entry, combined], ['--personality=gnu', '-T', str(script)], success=False)
        self.assertIn('incompatible section flags', message)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
