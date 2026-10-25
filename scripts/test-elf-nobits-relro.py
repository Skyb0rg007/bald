#!/usr/bin/env python3
"""ELF family regression against GNU ld and pinned LLD."""
import subprocess
import sys
import unittest
from script_support import load_script, require_linux_x86_64

base = load_script("test-z4-resolution.py", "family_support")
# The shared fixture module owns reference linker paths.
base.GNU = base.base.GNU


class Family(unittest.TestCase):
    setUp = base.Resolution.setUp
    run_tool = base.Resolution.run_tool
    obj = base.Resolution.obj
    elf_linkers = base.Resolution.elf_linkers
    read = base.Resolution.read
    dso = base.Resolution.dso
    symbol = base.Resolution.symbol


    def test_nobits_relro_protection(self):
        require_linux_x86_64(self)
        probe = ('import ctypes,resource,sys; resource.setrlimit(resource.RLIMIT_CORE,(0,0)); '
                 'lib=ctypes.CDLL(sys.argv[1]); getattr(lib,sys.argv[2])()')
        for align in [8, 4096]:
            for tail in [False, True]:
                source = (f'.section .data.rel.ro,"aw",@nobits\n.balign {align}\n'
                          '.globl protected_data\nprotected_data: .zero 8\n')
                if tail:
                    source += (f'.section .bss.rel.ro,"aw",@nobits\n.balign {align}\n'
                               '.globl protected_bss\nprotected_bss: .zero 8\n')
                source += ('.section .got,"aw",@progbits\n.globl protected_got\nprotected_got: .quad 0\n'
                           '.data\n.globl mutable\nmutable: .quad 0\n.text\n')
                targets = [('data', 'protected_data'), ('dynamic', '_DYNAMIC'), ('got', 'protected_got'), ('mutable', 'mutable')]
                if tail:
                    targets.append(('bss', 'protected_bss'))
                for name, symbol in targets:
                    source += (f'.globl probe_{name}\nprobe_{name}: lea {symbol}(%rip),%rax\n'
                               'mov (%rax),%rdx; mov %rdx,(%rax); ret\n')
                (self.root / 'relro.s').write_text(source)
                self.run_tool(['as', 'relro.s', '-o', 'relro.o'])
                obj = 'relro.o'
                for ref, candidate in self.elf_linkers():
                    for linker in [ref, candidate]:
                        self.run_tool([linker, '-shared', '-Bsymbolic', '-z', 'relro',
                                       '-z', 'noexecstack', obj, '-o', 'out'])
                        for name, _ in targets:
                            with self.subTest(align=align, tail=tail, linker=str(linker), member=name):
                                child = subprocess.run([sys.executable, '-c', probe,
                                                        str(self.root / 'out'), 'probe_' + name],
                                                       capture_output=True, timeout=10)
                                protected = name != 'mutable' and not (name == 'bss' and ref == base.GNU)
                                self.assertEqual(child.returncode, -11 if protected else 0,
                                                 child.stderr.decode())


if __name__ == "__main__":
    unittest.main()
