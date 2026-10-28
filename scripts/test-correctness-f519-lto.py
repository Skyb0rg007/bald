#!/usr/bin/env python3
"""LLD LTO ordering, output names, and temporary-stage regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

PLUGIN = '/usr/lib/llvm-18/lib/LLVMgold.so'


class Lto(Audit):
    def source(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.write_text(text)
        obj = source.with_suffix('.o')
        self.checked(['clang-18', '-O1', '-fno-stack-protector', '-fno-pic', '-c', *flags, source, '-o', obj])
        return obj

    def test_f521_generated_constructors_follow_native_inputs_in_lld(self):
        start = self.source('start', 'volatile int value; extern void (*__init_array_start[])(void), (*__init_array_end[])(void); '
                            'void _start(void){for(void(**p)(void)=__init_array_start;p<__init_array_end;p++)(*p)(); '
                            '__asm__ volatile("syscall"::"a"(60L),"D"((long)value):"rcx","r11","memory");__builtin_unreachable();}')
        for thin in [False, True]:
            objects = []
            for letter, digit in [('A', 1), ('B', 2), ('C', 3)]:
                flags = ['-flto=thin' if thin else '-flto'] if letter == 'B' else []
                objects.append(self.source(letter, 'extern volatile int value; __attribute__((constructor)) '
                                           f'static void ctor{letter}(void){{value=value*10+{digit};}}', flags))
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    flags = ['-plugin', PLUGIN] if flavor == 'bald' or not reference else []
                    result, image = self.link(flavor, [objects[0], objects[1], objects[2], start], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.tool([image]).returncode, 132 if flavor == 'ld.lld' else 123)


if __name__ == '__main__':
    Lto.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
