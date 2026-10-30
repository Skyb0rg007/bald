#!/usr/bin/env python3
"""F1515: emitted static relocation tables are not LLD script orphans."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Orphans(Audit):
    def script(self):
        script = self.root / 'layout.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                          '. = ALIGN(0x1000); .data : { *(.data) } .bss : { *(.bss) } '
                          '.debug_info 0 : { *(.debug_info) } '
                          '.ARM.attributes 0 : { *(.ARM.attributes) } .comment 0 : { *(.comment) } .symtab 0 : { *(.symtab) } '
                          '.strtab 0 : { *(.strtab) } .shstrtab 0 : { *(.shstrtab) } }')
        return script

    def test_emitted_rel_and_rela_headers_and_diagnostics(self):
        for target, source, reloc in [
            ('x86_64-linux-gnu', '.globl _start\n_start:mov value(%rip),%edi;mov $60,%eax;syscall\n.data\nvalue:.long 42\n.quad _start\n', '.rela.data'),
            ('i386-linux-gnu', '.globl _start\n_start:mov $1,%eax;mov value,%ebx;int $0x80\n.data\nvalue:.long 42\n.long _start\n', '.rel.data'),
            ('aarch64-linux-gnu', '.globl _start\n_start:mov x0,#42;mov x8,#93;svc #0\n.data\n.xword _start\n', '.rela.data'),
            ('armv7a-linux-gnueabihf', '.syntax unified\n.arm\n.globl _start\n_start:mov r0,#42;mov r7,#1;svc #0\n.data\n.word _start\n', '.rel.data'),
        ]:
            obj = self.obj('input', source + '.section .debug_info,"",%progbits\n.long _start\n', target)
            for policy in ['warn', 'error']:
                for reference in [True, False]:
                    with self.subTest(target=target, policy=policy, reference=reference):
                        result, image = self.link('ld.lld', [obj], ['-T', self.script(), '--emit-relocs', '--orphan-handling=' + policy], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        self.assertNotIn(b'orphan section', result.stderr)
                        parsed = Elf(image)
                        for name in [reloc, ('.rela.debug_info' if reloc.startswith('.rela') else '.rel.debug_info')]:
                            header = parsed.sections[name]
                            self.assertIn(header[1], [4, 9])
                            self.assertTrue(header[5] > 0)
                            self.assertEqual(parsed.headers[header[6]], parsed.sections['.symtab'])
                            target_name = '.data' if name == reloc else '.debug_info'
                            self.assertEqual(parsed.headers[header[7]], parsed.sections[target_name])
                        if target.startswith('x86_64'):
                            self.assertEqual(self.tool([image]).returncode, 42)

    def test_real_orphans_and_relocation_named_progbits_still_report(self):
        for section in ['.real_orphan', '.rela.lookalike']:
            obj = self.obj('input', '.globl _start\n_start:ret\n.data\n.quad _start\n.section ' + section + ',"a",@progbits\n.byte 42\n')
            for reference in [True, False]:
                for policy in ['warn', 'error']:
                    with self.subTest(section=section, reference=reference, policy=policy):
                        result, _ = self.link('ld.lld', [obj], ['-T', self.script(), '--emit-relocs', '--orphan-handling=' + policy], reference=reference)
                        self.assertEqual(result.returncode == 0, policy == 'warn', result.stderr.decode())
                        self.assertIn(section.encode(), result.stderr)
                        self.assertNotIn(b'orphan section `.rela.data', result.stderr)

    def test_allocated_dynamic_relocations_still_report(self):
        obj = self.obj('input', '.globl _start\n_start:ret\n.data\n.quad external\n')
        for reference in [True, False]:
            result, _ = self.link('ld.lld', [obj], ['-shared', '-T', self.script(), '--orphan-handling=warn'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(b'.rela.dyn', result.stderr)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
