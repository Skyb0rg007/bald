#!/usr/bin/env -S uv run --managed-python --script
"""Fourth cataloged repair batch, retaining the previous 22 regression checks."""
from pathlib import Path
import re
import struct
import unittest
from script_support import load_script

previous = load_script('test-third-cataloged-ten.py', 'third_cataloged_ten')
base = previous.base


class FourthTen(previous.ThirdTen):
    def dump(self, section):
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out'])
        return (self.root / 'section.bin').read_bytes()

    def test_fourth_Y12_1_default_version_archive_priority(self):
        entry = self.obj('main', '.text\n.globl _start\n_start: call value\n'
                         'mov %eax,%edi\nmov $60,%eax\nsyscall\n'
                         '.section .note.GNU-stack,"",@progbits\n')
        for name, symbol, value in [('versioned', 'impl', 7), ('plain', 'value', 99)]:
            extra = '.symver impl,value@@V2\n' if name == 'versioned' else ''
            obj = self.obj(name, f'.text\n.globl {symbol}\n{symbol}: mov ${value},%eax\nret\n'
                           + extra + '.section .note.GNU-stack,"",@progbits\n')
            self.run_tool(['ar', 'rcs', name + '.a', obj])
        (self.root / 'v.map').write_text('V2 {};')
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-o', 'out', entry, 'versioned.a', 'plain.a',
                               '--version-script=v.map'])
                result = self.run_tool([self.root / 'out'], success=False)
                self.assertEqual(result.returncode, 7)

    def test_fourth_Y12_4_exact_cpp_undefined_version(self):
        (self.root / 'v.map').write_text('V { global: extern "C++" { "provided()"; }; };')
        obj = self.obj('cpp', '.text\n.globl _Z8providedv\n_Z8providedv: ret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-shared', '-o', 'out', obj,
                               '--version-script=v.map', '--no-undefined-version'])
                result = self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                                       '--version-script=v.map', '--no-undefined-version'], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('provided()', result.stderr)

    def test_fourth_Y12_5_duplicate_versions_warn(self):
        obj = self.obj('foo', '.text\n.globl foo\nfoo: ret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        (self.root / 'v.map').write_text('A { global: foo; }; B { global: foo; };')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            result = self.run_tool([linker, '-shared', '-o', 'out', obj, '--version-script=v.map'])
            self.assertIn('warning:', result.stderr)
            self.assertIn('foo@@A', self.read('--dyn-syms', '-W'))
            quiet = self.run_tool([linker, '-shared', '-o', 'out', obj,
                                   '--version-script=v.map', '--no-warnings'])
            self.assertNotIn('warning:', quiet.stderr)
            result = self.run_tool([linker, '-shared', '-o', 'out', obj,
                                   '--version-script=v.map', '--fatal-warnings'], success=False)
            self.assertNotEqual(result.returncode, 0)

    def test_fourth_Y12_6_exact_local_undefined_version(self):
        (self.root / 'v.map').write_text('V { local: missing; };')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            result = self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                                   '--version-script=v.map'], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('missing', result.stderr)
            self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                           '--version-script=v.map', '--undefined-version'])
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                           '--version-script=v.map', '--no-undefined-version'])

    def test_fourth_Y2_8_unsigned_script_division(self):
        for pair in self.elf_linkers():
            for linker in pair:
                lld = str(linker).endswith('ld.lld')
                for op, expected in [('/', (1 << 63) - 1 if lld else 0),
                                     ('%', 1 if lld else (1 << 64) - 1)]:
                    self.run_tool([linker, '-o', 'out', 'entry.o', f'--defsym=result=(-1){op}2'])
                    self.assertEqual(self.symbols()['result'], expected)
                    (self.root / 's.ld').write_text(f'input_value = -1; result = input_value {op} 2;')
                    for form in [['-T', 's.ld'], ['s.ld']]:
                        self.run_tool([linker, '-o', 'out', 'entry.o', *form])
                        self.assertEqual(self.symbols()['result'], expected)

    def test_fourth_Y2_9_missing_section_size_zero(self):
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', 'entry.o', '--defsym=result=SIZEOF(.absent)'])
            self.assertEqual(self.symbols()['result'], 0)
            result = self.run_tool([linker, '-o', 'out', 'entry.o',
                                   '--defsym=result=ADDR(.absent)'], success=False)
            self.assertNotEqual(result.returncode, 0)
        result = self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o',
                               '--defsym=result=SIZEOF(.absent)'], success=False)
        self.assertNotEqual(result.returncode, 0)

    def test_fourth_Y2_10_script_patterns_do_not_load_objects(self):
        obj = self.obj('extra', '.data\n.globl extra\nextra: .quad 42\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for name in ['missing.o', obj]:
            (self.root / 's.ld').write_text(f'SECTIONS {{ .extra : {{ {name}(.data) }} }} INSERT AFTER .text;')
            for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 's.ld'])
                self.assertNotIn('extra', self.symbols())

    def test_fourth_Y6_2_s390_gotoff_unsigned_range(self):
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .got : { *(.got) } '
                                      '.data : { *(.data) } .text : { *(.text) } }')
        for bits in [16, 32]:
            for kind in ['GOTOFF', 'PLTOFF']:
                directive = '.short' if bits == 16 else '.long'
                relocation = {('GOTOFF', 16): 27, ('GOTOFF', 32): 13,
                              ('PLTOFF', 16): 34, ('PLTOFF', 32): 35}[kind, bits]
                obj = self.obj('s390', '.text\n.globl _start\n_start: br %r14\n'
                               '.section .got,"aw",@progbits\n.quad 0\n.data\n.globl field\n'
                               f'field: {directive} 0\n.reloc field,R_390_GOTOFF16,target\n'
                               '.quad _GLOBAL_OFFSET_TABLE_\n', 's390x-linux-gnu')
                # LLVM accepts only some symbolic s390 relocation names.
                # Replace the known GOTOFF16 type in the ELF64 big-endian RELA.
                data = bytearray((self.root / obj).read_bytes())
                shoff = struct.unpack_from('>Q', data, 40)[0]
                shsize, count = struct.unpack_from('>HH', data, 58)
                for i in range(count):
                    header = shoff + i * shsize
                    if struct.unpack_from('>I', data, header + 4)[0] == 4:
                        offset, size = struct.unpack_from('>QQ', data, header + 24)
                        for entry in range(offset, offset + size, 24):
                            if struct.unpack_from('>I', data, entry + 12)[0] == 27:
                                struct.pack_into('>I', data, entry + 12, relocation)
                (self.root / obj).write_bytes(data)
                for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                    for target in [0x10000 + (1 << bits) - 1, 0x10000]:
                        self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld',
                                       f'--defsym=target={target}'])
                        got_base = self.symbols()['_GLOBAL_OFFSET_TABLE_']
                        self.assertEqual(int.from_bytes(self.dump('.data')[:bits // 8], 'big'),
                                         (target - got_base) & ((1 << bits) - 1))
                    for delta in [1 << bits, -(1 << (bits - 1)) - 1]:
                        result = self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld',
                                               f'--defsym=target={got_base + delta}'], success=False)
                        self.assertNotEqual(result.returncode, 0)

    def test_fourth_Y6_5_pc16_wraps(self):
        for target in ['i386-linux-gnu', 'x86_64-linux-gnu']:
            obj = self.obj('pc16', '.code16\n.text\n.globl _start\n_start: jmp target\n'
                           '.section .far,"ax",@progbits\n.globl target\ntarget: nop\n'
                           '.section .note.GNU-stack,"",@progbits\n', target)
            (self.root / 's.ld').write_text('SECTIONS { . = 0x100000; .text : { *(.text) } '
                                          '. = 0x110000; .far : { *(.far) } }')
            linkers = [base.GNU, self.root / 'bald']
            if target.startswith('i386'):
                linkers += [base.REFS['ld.lld'], self.root / 'ld.lld']
            emulation = ['-m', 'elf_i386'] if target.startswith('i386') else []
            for linker in linkers:
                self.run_tool([linker, *emulation, '-o', 'out', obj, '-T', 's.ld'])
                self.assertEqual(self.dump('.text'), b'\xe9\xfd\xff')
            if target.startswith('x86_64'):
                for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                    result = self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'], success=False)
                    self.assertNotEqual(result.returncode, 0)

    def test_fourth_Y6_7_aarch64_gotpcrel32(self):
        for target, endian in [('aarch64-linux-gnu', '<'), ('aarch64_be-linux-gnu', '>')]:
            obj = self.obj('gotpc', '.text\n.globl _start\n_start: ret\n.data\n'
                           '.globl field\nfield: .word 0\n.reloc field,R_AARCH64_GOTPCREL32,_start\n',
                           target)
            for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                self.run_tool([linker, '-o', 'out', obj])
                symbols = self.symbols()
                got = self.dump('.got')
                slot = got.index(struct.pack(endian + 'Q', symbols['_start']))
                section = self.read('-SW')
                address = int(re.search(r'\.got\s+PROGBITS\s+([0-9a-f]+)', section)[1], 16)
                self.assertEqual(struct.unpack(endian + 'i', self.dump('.data')[:4])[0],
                                 address + slot - symbols['field'])
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            # Shared, preemptible targets still allocate an address slot and
            # carry its dynamic relocation; the field addend remains local.
            shared = self.obj('gotpc_shared', '.text\n.globl exported\nexported: ret\n.data\n'
                              '.globl field\nfield: .word 0\n'
                              '.reloc field,R_AARCH64_GOTPCREL32,exported+12\n',
                              'aarch64-linux-gnu')
            self.run_tool([linker, '-shared', '-o', 'out', shared])
            symbols = self.symbols()
            relocations = self.read('-rW')
            slot = int(re.search(r'([0-9a-f]+)\s+\S+\s+R_AARCH64_GLOB_DAT\s+\S+\s+exported',
                                 relocations)[1], 16)
            self.assertEqual(struct.unpack('<i', self.dump('.data')[:4])[0],
                             slot + 12 - symbols['field'])
            for addend in [1 << 32, -(1 << 32)]:
                overflow = self.obj('gotpc_overflow', '.text\n.globl _start\n_start: ret\n'
                                    '.data\nfield: .word 0\n'
                                    f'.reloc field,R_AARCH64_GOTPCREL32,_start{addend:+d}\n',
                                    'aarch64-linux-gnu')
                result = self.run_tool([linker, '-o', 'out', overflow], success=False)
                self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
