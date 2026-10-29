#!/usr/bin/env python3
"""ICF flag identity, merged script values and mixed LTO COMMON sizes."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

PLUGIN = os.environ.get('BALD_TEST_LLVM_GOLD', '/usr/lib/llvm-18/lib/LLVMgold.so')


class ElfRepairs(Audit):
    def symbols(self, path):
        rows = self.checked(['nm', '-S', '--defined-only', path]).decode().splitlines()
        return {r.split()[-1]: int(r.split()[0], 16) for r in rows if len(r.split()) >= 3}

    def checked_link(self, mode, objects, flags=(), reference=False, output='semantic'):
        result, image = self.link(mode, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return image

    def test_f1321_icf_preserves_all_section_flags(self):
        for extra in ['R', 'l']:
            obj = self.obj('icf', '.globl _start,f1,f2,f3\n.text\n_start:lea f1(%rip),%rax\nlea f2(%rip),%rdx\ncmp %rdx,%rax\nsete %dil\nlea f3(%rip),%rax\ncmp %rdx,%rax\nsetne %cl\nor %cl,%dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall\n.section .text.f1,"ax'+extra+'",@progbits\nf1:mov $7,%eax;ret\n.section .text.f2,"ax",@progbits\nf2:mov $7,%eax;ret\n.section .text.f3,"ax",@progbits\nf3:mov $7,%eax;ret\n')
            for gc in [[], ['--gc-sections', '-u', 'f3']]:
                flags = ['--icf=all', *gc]
                for reference in [True, False]:
                    image = self.checked_link('ld.lld', [obj], flags, reference)
                    self.assertEqual(self.tool([image]).returncode, 0)

    def test_f1431_merge_values_in_defsym_and_script_arithmetic(self):
        obj = self.obj('merge', '.section .rodata.str1.1,"aMS",@progbits,1\n.globl s_first\n.asciz "pad"\ns_first:.asciz "hello"\n.text\n.globl _start\n_start:lea s_first(%rip),%rax\nmovzbl alias(%rip),%edi\nmov $60,%eax\nsyscall\n')
        for mode in ['bald', 'ld.lld']:
            for style in ['defsym', 'explicit', 'implicit', 'replacing']:
                with self.subTest(mode=mode, style=style):
                    flags = ['--gc-sections', '-e', '_start']
                    script = self.root/'symbols.ld'
                    if style == 'defsym':
                        flags += ['--defsym=alias=s_first+2']
                    else:
                        text = 'alias = s_first + 2;'
                        if style == 'replacing':
                            text = 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000) + 3; .rodata : { BYTE(90); . = ALIGN(16); *(.rodata*) } '+text+' }'
                        script.write_text(text)
                        flags += [script] if style == 'implicit' else ['-T', script]
                    for reference in [True, False]:
                        image = self.checked_link(mode, [obj], flags, reference)
                        syms = self.symbols(image)
                        if not reference or 'alias' in syms:
                            self.assertEqual(syms['alias'], syms['s_first'] + 2)
                        self.assertEqual(self.tool([image]).returncode, ord('l'))
                    self.compare(mode, [obj], flags)

    def test_f1411_native_common_size_survives_lto(self):
        start = self.obj('start', '.globl _start\n.text\n_start:call fill\ncall ir\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for thin in [False, True]:
            path = self.root/'ir.c'
            path.write_text('int big[4] __attribute__((aligned(256))); int ir(void){return big[0];}')
            ir = self.root/'ir.o'
            self.checked(['clang', '-O1', '-fcommon', '-ffreestanding', '-fno-pic', '-flto=thin' if thin else '-flto', '-c', path, '-o', ir])
            path = self.root/'native.c'
            path.write_text('volatile int big[64] __attribute__((aligned(64))); void fill(void){for(int i=0;i<64;i++)big[i]=42;}')
            native = self.root/'native.o'
            self.checked(['clang', '-O1', '-fcommon', '-ffreestanding', '-fno-pic', '-c', path, '-o', native])
            for objects in [[ir, native], [native, ir]]:
                for mode in ['bald', 'ld.lld']:
                    for reference in [True, False]:
                        with self.subTest(thin=thin, first=objects[0].name, mode=mode, reference=reference):
                            flags = ['-plugin', PLUGIN] if mode == 'bald' or not reference else []
                            image = self.checked_link(mode, [start, *objects], flags, reference)
                            facts = elf(image)
                            row = next(r for r in self.checked(['readelf', '-sW', image]).decode().splitlines() if r.split()[-1:] == ['big'])
                            self.assertEqual(int(row.split()[2]), 256)
                            self.assertEqual(self.symbols(image)['big'] % 256, 0)
                            self.assertEqual(self.tool([image]).returncode, 42)


if __name__ == '__main__':
    ElfRepairs.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
