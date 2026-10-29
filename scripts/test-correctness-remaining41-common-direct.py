#!/usr/bin/env python3
"""GNU COMMON direct binding mixed with replayed and native-weak definitions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Direct(Audit):
    def common(self, hidden=False):
        return self.obj('common', '.text\n.globl _start\n_start: mov fast(%rip),%edi; add slow(%rip),%edi; add $42,%edi; mov $60,%eax; syscall\n.comm fast,8,16\n.comm slow,8,64\n' + ('.hidden slow\n' if hidden else ''))

    def library(self, kind):
        fast = '.data\n.p2align 3\n.globl fast\n.type fast,@object\n.size fast,8\nfast: .quad 7\n'
        slow = {'weak': '.data\n.weak slow\n.type slow,@object\n.size slow,8\nslow: .quad 9\n',
                'bss': '.bss\n.globl slow\n.type slow,@object\n.size slow,16\nslow: .zero 16\n',
                'zero': '.data\n.globl slow\n.type slow,@object\n.size slow,0\nslow: .quad 9\n',
                'hidden': '.data\n.globl slow\n.type slow,@object\n.size slow,8\nslow: .quad 9\n'}[kind]
        obj = self.obj('provider', fast + slow)
        lib = self.root / 'libmixed.so'
        self.checked(['ld', '-shared', '-soname', lib.name, obj, '-o', lib])
        return lib

    def compare_oracle(self, objects):
        expected = None
        for reference in [True, False]:
            flags = ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', str(self.root)]
            if reference:
                result, image = self.link('bald', objects, flags, reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                image, _ = self.compare('bald', objects, flags)
                self.compare('bald', objects, flags)
            elf = Elf(image)
            symbols = elf.symbols()
            facts = {'symbols': {name: [symbols[name][1], symbols[name][2], symbols[name][3] if symbols[name][5] != 2 else None, symbols[name][4] != 0, symbols[name][5]] for name in ['fast', 'slow']},
                     'runtime': self.tool([image]).returncode}
            if reference:
                expected = facts
            else:
                self.assertEqual(facts, expected, [p.name for p in objects])

    def test_mixed_initialized_and_deferred_common(self):
        for kind in ['weak', 'bss', 'zero', 'hidden']:
            common = self.common(kind == 'hidden')
            lib = self.library(kind)
            for order in [[lib, common], [common, lib]]:
                with self.subTest(kind=kind, order=[p.name for p in order]):
                    self.compare_oracle(order)

    def test_native_weak_history_preserves_order(self):
        common = self.common()
        lib = self.library('bss')
        weak = self.obj('weak', '.data\n.weak fast\n.type fast,@object\n.size fast,8\nfast: .quad 3\n')
        for order in [[lib, weak, common], [lib, common, weak], [weak, lib, common]]:
            with self.subTest(order=[p.name for p in order]):
                self.compare_oracle(order)


if __name__ == '__main__':
    unittest.main()
