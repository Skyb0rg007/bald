#!/usr/bin/env python3
"""Marker GC follows reachability, independently of relocation multiplicity."""
from pathlib import Path
import platform
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class MarkerContract(Audit):
    def program(self, extra):
        return self.obj('start', '.text\n.globl _start\n.weak __start_registry,__stop_registry\n'
                        '_start:lea __start_registry(%rip),%rax\nxor %edi,%edi\n'
                        'test %rax,%rax\nsete %dil\nmov $60,%eax\nsyscall\n' +
                        '.quad __start_registry,__stop_registry\n' * extra)

    def test_duplicate_references_do_not_retain_identifier_sections(self):
        first = self.obj('first', '.section registry,"a",@progbits\n.globl anchor\nanchor:.long 11\n')
        second = self.obj('second', '.section registry,"a",@progbits\n.long 31\n')
        for extra in range(4):
            start = self.program(extra)
            for flavor in ['bald', 'ld.lld']:
                for threads in [1, 4]:
                    for policy, root, expected in [
                        ('start-stop-gc', [], []),
                        ('nostart-stop-gc', [], [11, 31]),
                        ('start-stop-gc', ['-u', 'anchor'], [11]),
                        ('start-stop-gc', ['-u', '__start_registry'], [11, 31]),
                    ]:
                        # LLD does not implement GNU's explicit marker-root extension.
                        if flavor == 'ld.lld' and root == ['-u', '__start_registry']:
                            continue
                        with self.subTest(extra=extra, flavor=flavor, threads=threads, policy=policy, root=root):
                            flags = ['--gc-sections', '-z', policy, f'--threads={threads}', *root]
                            if flavor == 'bald':
                                flags.append('--personality=gnu')
                            image, _ = self.compare(flavor, [start, first, second], flags)
                            elf = Elf(image)
                            data = elf.section_bytes(elf.sections['registry']) if 'registry' in elf.sections else b''
                            self.assertEqual(sorted(v[0] for v in struct.iter_unpack('<I', data)), expected)
                            self.assertEqual(elf.symbols().get('__start_registry', (0,))[0] == 0, not expected)
                            if sys.platform.startswith('linux') and platform.machine() == 'x86_64':
                                self.assertEqual(self.tool([image]).returncode, int(not expected))

    def test_unreachable_marker_cycles_do_not_create_roots(self):
        for count in [1, 2, 3]:
            obj = self.obj('cycle', '.text\n.globl _start\n.weak __start_alpha\n'
                           '_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n' +
                           '.quad __start_alpha\n' * count +
                           '.section alpha,"a",@progbits\n.quad later\n'
                           '.section .text.later,"ax",@progbits\nlater:ret\n'
                           '.quad __start_beta,__start_beta\n'
                           '.section beta,"a",@progbits\n.quad missing_definition\n')
            image, _ = self.compare('bald', [obj], ['--personality=gnu', '--gc-sections', '-z', 'start-stop-gc'])
            elf = Elf(image)
            self.assertNotIn('alpha', elf.sections)
            self.assertNotIn('beta', elf.sections)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
