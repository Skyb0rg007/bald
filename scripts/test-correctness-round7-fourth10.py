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


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
