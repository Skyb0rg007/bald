#!/usr/bin/env python3
"""Protected PC-relative addresses stay local while absolute words stay symbolic."""
import ctypes
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Protected(Audit):
    def test_relative_addresses_and_words(self):
        targets = ['x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu',
                   'riscv32-linux-gnu', 'i386-linux-gnu', 'armv7-linux-gnueabihf',
                   'powerpc-linux-gnu', 'powerpc64le-linux-gnu', 's390x-linux-gnu']
        source = self.root / 'library.c'
        source.write_text('int pf(void){return 7;} void *getpf(void){return (void*)pf;}\n'
                          'void *absolute_word = (void*)pf;\n')
        for target in targets:
            for cc in (['clang', 'gcc'] if target == targets[0] else ['clang']):
                with self.subTest(target=target, cc=cc):
                    obj = self.root / 'library.o'
                    target_flags = ['--target=' + target] if cc == 'clang' else []
                    self.checked([cc, *target_flags, '-O1', '-fPIC', '-fvisibility=protected',
                                  '-c', source, '-o', obj])
                    words = self.obj('words', '.section .rodata\n.globl rel_ro\nrel_ro: .long pf - .\n'
                                     '.data\n.globl rel_rw\nrel_rw: .long pf - .\n', target)
                    for flavor in ('bald', 'ld.lld'):
                        # Native GNU is the binding oracle; cross relative fields also
                        # agree with LLD, whose absolute protected policy differs.
                        references = (True, False) if target == targets[0] or flavor == 'ld.lld' else (False,)
                        for reference in references:
                            result, image = self.link(flavor, [obj, words], ['-shared', '-z', 'noexecstack'], reference=reference,
                                                      output=f'{target}-{cc}-{flavor}-{reference}.so')
                            self.assertEqual(result.returncode, 0, (target, cc, flavor, reference, result.stderr))
                            elf = Elf(image)
                            symbols = elf.symbols()
                            for name in ('rel_ro', 'rel_rw'):
                                address = symbols[name][0]
                                value, = struct.unpack(elf.endian + 'i', elf.bytes_at(address, 4))
                                self.assertEqual(value, symbols['pf'][0] - address)
                            report = self.checked(['readelf', '-rW', image]).decode()
                            # Only the absolute pointer is loader-bound in GNU mode.
                            pf_records = [line for line in report.splitlines() if re.search(r'\bpf(?:\s|$)', line)]
                            self.assertEqual(bool(pf_records), flavor == 'bald',
                                             (target, cc, flavor, reference, report))
                            self.assertFalse(any(re.search(r'\bR_\w+_(?:PC32|PC64|PREL\d*|REL32|DISP\d*)\b', line) for line in pf_records), report)
                            if target == targets[0]:
                                library = ctypes.CDLL(str(image))
                                library.getpf.restype = ctypes.c_void_p
                                self.assertEqual(library.getpf(), ctypes.cast(library.pf, ctypes.c_void_p).value)
                                self.assertEqual(library.pf(), 7)

    def test_default_visible_function_still_requires_local_binding(self):
        obj = self.obj('default', '.text\n.globl pf,getpf\n.type pf,@function\n'
                       'pf: ret\ngetpf: lea pf(%rip),%rax; ret\nmovabs $pf@GOTOFF,%rax; ret\n')
        for mode in ([], ['-Bsymbolic'], ['-Bsymbolic-functions']):
            for flavor in ('bald', 'ld.lld'):
                for reference in (True, False):
                    result, _ = self.link(flavor, [obj], ['-shared', *mode], reference=reference)
                    self.assertEqual(result.returncode == 0, bool(mode),
                                     (mode, flavor, reference, result.stderr))

    def test_s390x_pc64_is_local(self):
        obj = self.obj('pc64', '.text\n.globl pf\n.protected pf\n.type pf,@function\npf: br %r14\n'
                       '.data\n.globl relative\nrelative: .quad pf - .\n', 's390x-linux-gnu')
        for flavor in ('bald', 'ld.lld'):
            result, image = self.link(flavor, [obj], ['-shared'])
            self.assertEqual(result.returncode, 0, result.stderr)
            elf = Elf(image)
            symbols = elf.symbols()
            address = symbols['relative'][0]
            self.assertEqual(struct.unpack('>q', elf.bytes_at(address, 8))[0], symbols['pf'][0] - address)
            self.assertNotRegex(self.checked(['readelf', '-rW', image]).decode(), r'\bpf\b')

    def test_x86_full_scanner_keeps_relative_words_local(self):
        obj = self.obj('full', '.text\n.globl pf,getpf\n.protected pf\n.type pf,@function\n'
                       'pf: ret\ngetpf: lea pf(%rip),%rax; ret\nmovabs $pf@GOTOFF,%rax; ret\n'
                       '.section .rodata\n.long pf - .\n.data\n.long pf - .\n')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-shared', '--defsym=absolute=1'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            if not reference:
                self.assertNotRegex(self.checked(['readelf', '-rW', image]).decode(), r'\bpf\b')

    def test_x86_got_binds_locally_while_absolute_word_stays_symbolic(self):
        obj = self.obj('got', '.text\n.globl pf,getpf\n.protected pf\n.type pf,@function\n'
                       'pf: ret\n.type getpf,@function\ngetpf: mov pf@GOTPCREL(%rip),%rax; ret\n'
                       '.data\n.globl absolute_word\nabsolute_word: .quad pf\n')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-shared', '--no-relax'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            elf = Elf(image)
            symbols = elf.symbols()
            getpf = symbols['getpf'][0]
            code = elf.bytes_at(getpf, 8)
            self.assertEqual(code[:3], b'\x48\x8b\x05')
            displacement, = struct.unpack('<i', code[3:7])
            got = getpf + 7 + displacement
            report = self.checked(['readelf', '-rW', image]).decode()
            records = {int(line.split()[0], 16): line for line in report.splitlines()
                       if re.match(r'^\s*[0-9a-f]{16}\s', line)}
            # GNU binds its own protected function's GOT locally, while an
            # absolute pointer remains symbolic for canonical address binding.
            self.assertRegex(records[got], r'R_X86_64_RELATIVE\s+' + f'{symbols["pf"][0]:x}' + r'\s*$')
            self.assertRegex(records[symbols['absolute_word'][0]], r'R_X86_64_64\s+\w+\s+pf\b')


if __name__ == '__main__':
    unittest.main()
