#!/usr/bin/env python3
"""Regression coverage for round 7, F1364--F1373."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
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


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
