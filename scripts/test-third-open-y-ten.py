#!/usr/bin/env -S uv run --managed-python --script
"""The third ten open Y entries, frozen at f16a88f47, with reference controls."""
import re
import shutil
import struct
import unittest
from script_support import load_script

previous = load_script('test-fifth-cataloged-ten.py', 'fifth_cataloged_ten')
base = previous.base


class ThirdOpenY(previous.FifthTen):
    def test_y21_7_memory_dependencies(self):
        cases = [
            ('base = 0x10000; extent = 0x100;', 'base', 'extent', []),
            ('', 'base', 'extent', ['--defsym=base=0x10000', '--defsym=extent=0x100']),
            ('', 'ORIGIN(later)', 'LENGTH(later)', []),
            ('base = next; next = 0x10000;', 'base', '0x100', []),
        ]
        for prefix, origin, length, args in cases:
            (self.root / 's.ld').write_text(prefix + '\nMEMORY { first : ORIGIN = ' + origin +
                ', LENGTH = ' + length + '\n later : ORIGIN = 0x10000, LENGTH = 0x100 }\n'
                'SECTIONS { .text : { *(.text) } > first value = ORIGIN(first) + LENGTH(first); }')
            for linker in [base.GNU, self.root / 'bald']:
                self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 's.ld', *args])
                self.assertEqual(self.symbols()['_start'], 0 if origin == 'ORIGIN(later)' or 'base = next' in prefix else 0x10000, (str(linker), prefix, origin, args))
                self.assertEqual(self.symbols()['value'], (1 << 64) - 1 if origin == 'ORIGIN(later)' else (0x100 if 'base = next' in prefix else 0x10100))
        for expression in ['missing', 'ORIGIN(first)']:
            later = 'ORIGIN(first)' if expression == 'ORIGIN(later)' else '0'
            (self.root / 's.ld').write_text(f'MEMORY {{ first : ORIGIN = {expression}, LENGTH = 16\n'
                                          f'later : ORIGIN = {later}, LENGTH = 16 }}')
            result = self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', '-T', 's.ld'], False)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('panicked', result.stderr)

    def test_y21_8_raw_noload_region(self):
        obj = self.obj('raw', '.section .first,"aw",@progbits\n.byte 1\n'
                       '.section .reserve,"aw",@nobits\n.zero 32\n'
                       '.section .last,"aw",@progbits\n.byte 2\n')
        for at in ['', 'AT> ram']:
            (self.root / 's.ld').write_text('MEMORY { ram : ORIGIN = 0x1000, LENGTH = 0x100 }\n'
                'SECTIONS { .first : { *(.first) } > ram\n'
                '.reserve (NOLOAD) : { *(.reserve) } > ram ' + at + '\n'
                '.last : { *(.last) } > ram }')
            for linker in [base.GNU, self.root / 'bald']:
                self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld', '--oformat=binary'])
                self.assertEqual((self.root / 'out').read_bytes(), b'\1\2', (str(linker), at))
                self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'])
                headers = self.read('-SW')
                self.assertRegex(headers, r'\.last\s+PROGBITS\s+0*1021\s')

    def test_y21_11_region_overflow_totals(self):
        obj = self.obj('overflow', '.section .one,"aw",@progbits\n.zero 20\n'
                       '.section .two,"aw",@progbits\n.zero 30\n'
                       '.section .three,"aw",@progbits\n.zero 12\n')
        (self.root / 's.ld').write_text('MEMORY { ram : ORIGIN = 0x1000, LENGTH = 16\n'
                                      'other : ORIGIN = 0x2000, LENGTH = 8 }\n'
                                      'SECTIONS { .one : { *(.one) } > ram\n'
                                      '.two : { *(.two) } > ram\n'
                                      '.three : { *(.three) } > other }')
        for linker in [base.GNU, self.root / 'bald']:
            result = self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'], False)
            self.assertNotEqual(result.returncode, 0)
            for section in ['.one', '.three']:
                self.assertIn(section, result.stderr)
            self.assertRegex(result.stderr, r"region [`']ram' overflowed by 34 bytes")
            self.assertRegex(result.stderr, r"region [`']other' overflowed by 4 bytes")

    def test_y21_12_static_script_got(self):
        obj = self.obj('got', '.text\n.globl _start\n_start: mov value@GOTPCREL(%rip), %rax\nret\n'
                       '.data\n.globl value\nvalue: .quad 7\n')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                      '.data : { *(.data) } }')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '--no-relax', '-o', 'out', obj, '-T', 's.ld'])
            headers = self.read('-SW')
            self.assertRegex(headers, r'\.got\s+PROGBITS\s+.*\sWA\s')
            self.assertRegex(headers, r'\.got.plt\s+PROGBITS\s+.*\sWA\s')
            self.assertGreater(headers.index('.got '), headers.index('.data '))
            self.assertEqual(struct.unpack('<Q', self.dump('.got'))[0], self.symbols()['value'])
            self.assertEqual(len(self.dump('.got.plt')), 24)

    def test_y18_3_lld_pie_undefined_import(self):
        obj = self.obj('undefined', '.text\n.globl _start\n_start: call missing\nret\n'
                       '.data\n.quad missing\n')
        for option in [['-z', 'undefs'], ['--unresolved-symbols=ignore-all'],
                       ['--warn-unresolved-symbols']]:
            for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                self.run_tool([linker, '-pie', '-o', 'out', obj, *option])
                self.assertNotRegex(self.read('--dyn-syms', '-W'), r'UND\s+missing')
                self.assertNotIn('JUMP_SLOT', self.read('-rW'))
            result = self.run_tool([self.root / 'ld.lld', '-pie', '-o', 'out', obj], False)
            self.assertNotEqual(result.returncode, 0)
        self.run_tool([self.root / 'bald', '-pie', '-o', 'out', obj, '-z', 'undefs'])
        self.assertNotRegex(self.read('--dyn-syms', '-W'), r'UND\s+missing')

    def test_y18_4_moved_static_got(self):
        obj = self.obj('moved', '.text\n.globl _start\n_start: la.got $a0, value\njr $ra\n'
                       '.data\n.globl value\nvalue: .dword 7\n', 'loongarch64-linux-gnu')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj, '--section-start=.text=0x100000000'])
            got = int(re.search(r'\.got\s+PROGBITS\s+([0-9a-f]+)', self.read('-SW'))[1], 16)
            self.assertGreater(got, 0x100000000)
            self.assertEqual(struct.unpack('<Q', self.dump('.got'))[0], self.symbols()['value'])

    def test_y18_5_s390_dynamic_pc64(self):
        obj = self.obj('pc64', '.text\n.globl pointer\npointer: .quad target - .\n'
                       '.data\n.globl target\ntarget: .quad 7\n', 's390x-linux-gnu')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', '-z', 'notext', '-o', 'out', obj])
            self.assertRegex(self.read('-rW'), r'R_390_PC64\s+\S+\s+target')
            self.assertIn('TEXTREL', self.read('-dW'))
            self.assertEqual(self.dump('.text'), bytes(8))
            result = self.run_tool([linker, '-shared', '-z', 'text', '-o', 'out', obj], False)
            self.assertNotEqual(result.returncode, 0)
            self.run_tool([linker, '-shared', '-Bsymbolic', '-o', 'out', obj])
            self.assertNotIn('R_390_PC64', self.read('-rW'))

    def test_y18_6_sparc_register_symbols(self):
        obj = self.obj('registers', '.globl reg_2, reg_3\n.set reg_2, 2\n.set reg_3, 3\n'
                       '.text\n.globl _start\n_start: retl\nnop\n', 'sparc64-linux-gnu')
        # LLVM omits .register directives. Encode the GNU assembler's two
        # nameless STT_REGISTER records in otherwise ordinary LLVM output.
        data = bytearray((self.root / obj).read_bytes())
        section_table = struct.unpack_from('>Q', data, 40)[0]
        count = struct.unpack_from('>H', data, 60)[0]
        patched = 0
        for index in range(count):
            header = section_table + index * 64
            if struct.unpack_from('>I', data, header + 4)[0] != 2:
                continue
            offset, size = struct.unpack_from('>QQ', data, header + 24)
            for at in range(offset, offset + size, 24):
                value = struct.unpack_from('>Q', data, at + 8)[0]
                if value in [2, 3] and struct.unpack_from('>H', data, at + 6)[0] == 0xfff1:
                    struct.pack_into('>IBBH', data, at, 0, 0x1d, 0, 0)
                    patched += 1
        self.assertEqual(patched, 2)
        (self.root / obj).write_bytes(data)
        # LLD does not implement STT_REGISTER. GNU's ABI records have no name,
        # SHN_UNDEF, and st_value equal to the register number.
        reference = shutil.which('sparc64-linux-gnu-ld')
        for linker in ([reference] if reference else []) + [self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', obj])
            records = self.read('-sW')
            for register in [2, 3]:
                self.assertRegex(records, rf'0*{register}\s+0\s+REGISTER\s+GLOBAL\s+DEFAULT\s+UND')
        self.run_tool([self.root / 'bald', '-s', '-o', 'out', obj])
        self.assertNotIn('REGISTER', self.read('-sW'))

    def test_y17_2_ppc64_got_addends(self):
        for target, endian in [('powerpc64le-linux-gnu', '<'), ('powerpc64-linux-gnu', '>')]:
            obj = self.obj('addends', '.text\n.globl _start\n_start:\n'
                           'ld 3, value@got(2)\nld 4, value+8@got(2)\n'
                           'ld 5, value-8@got(2)\nld 6, value+8@got(2)\nblr\n'
                           '.data\n.globl value\nvalue: .quad 7,8\n', target)
            reference = shutil.which(target.replace('-linux-gnu', '-linux-gnu-ld'))
            for linker in ([reference] if reference else []) + [self.root / 'bald']:
                self.run_tool([linker, '--no-relax', '--no-toc-optimize', '-o', 'out', obj])
                got = self.dump('.got')
                values = struct.unpack(endian + 'Q' * (len(got) // 8), got)
                got_address = int(re.search(r'\]\s+\.got\s+\S+\s+([0-9a-fA-F]+)', self.read('-SW'))[1], 16)
                value = self.symbols()['value']
                self.assertEqual(set(values[1:]), {value, value + 8, value - 8})
                code = self.dump('.text')
                immediates = [struct.unpack_from(endian + 'I', code, n)[0] & 0xffff for n in [0, 4, 8, 12]]
                self.assertEqual(immediates[1], immediates[3])
                self.assertEqual(len(set(immediates)), 3)
                for displacement, addend in zip(immediates, [0, 8, -8, 8]):
                    signed = displacement - 0x10000 if displacement & 0x8000 else displacement
                    # The ABI header contains r2's TOC pointer. GNU rounds
                    # its base down to 256 bytes; it need not be GOT+0x8000.
                    self.assertEqual(values[(values[0] + signed - got_address) // 8], value + addend)

                # An interposable target needs one GLOB_DAT per distinct slot,
                # carrying each addend; repeated +8 references share a slot.
                self.run_tool([linker, '-shared', '-o', 'out', obj])
                relocations = self.read('-rW')
                self.assertEqual(relocations.count('R_PPC64_GLOB_DAT'), 3, relocations)
                self.assertRegex(relocations, r'value \+ 8')
                self.assertRegex(relocations, r'value - 8')
            imported = self.obj('imported', '.text\n.globl _start\n_start:\n'
                                'ld 3, value+8@got(2)\nld 4, value+8@got(2)\nblr\n', target)
            self.run_tool([self.root / 'bald', '-shared', '-o', 'libvalue.so', obj])
            self.run_tool([self.root / 'bald', '-o', 'out', imported, 'libvalue.so'])
            self.assertEqual(self.read('-rW').count('R_PPC64_GLOB_DAT'), 1)
            self.assertRegex(self.read('-rW'), r'value \+ 8')
            self.assertEqual(len(self.dump('.got')), 16)

    def test_y17_4_ppc64_absolute_personality(self):
        for target, abi in [('powerpc64le-linux-gnu', 2), ('powerpc64-linux-gnu', 2),
                            ('powerpc64-linux-gnu', 1)]:
            body = ('.section .opd,"aw",@progbits\n.globl personality\n'
                    '.type personality,@function\npersonality: .quad .Lbody, .TOC.@tocbase, 0\n'
                    '.text\n.Lbody: blr\n') if abi == 1 else (
                    '.text\n.globl personality\n.type personality,@function\npersonality: blr\n')
            lib = self.obj('personality', f'.abiversion {abi}\n' + body, target)
            provider = self.root / 'bald' if abi == 1 else base.REFS['ld.lld']
            self.run_tool([provider, '-shared', '-o', 'libpersonality.so', lib])
            obj = self.obj('unwind', f'.abiversion {abi}\n.text\n.globl _start\n_start:\n'
                           '.cfi_startproc\n.cfi_personality 0, personality\nblr\n.cfi_endproc\n', target)
            self.run_tool([self.root / 'bald', '-o', 'out', obj, 'libpersonality.so'])
            frames = self.read('-wf')
            self.assertRegex(frames, r'Augmentation data:\s+9c')
            self.assertRegex(self.read('-rW'), r'R_PPC64_GLOB_DAT\s+\S+\s+personality')
            self.assertNotIn('TEXTREL', self.read('-dW'))
            # Decode the rewritten pcrel/indirect field and verify it names
            # the exact GOT slot the loader binds to the personality.
            endian = '<' if target.startswith('powerpc64le') else '>'
            eh = self.dump('.eh_frame')
            augmentation = eh.index(b'zPR\0') + 4
            cursor = augmentation
            for _ in range(2):
                while eh[cursor] & 0x80: cursor += 1
                cursor += 1
            cursor += 2  # return register and augmentation length
            self.assertEqual(eh[cursor], 0x9c)
            field = cursor + 1
            relative = struct.unpack_from(endian + 'q', eh, field)[0]
            address = int(re.search(r'\.eh_frame\s+PROGBITS\s+([0-9a-f]+)', self.read('-SW'))[1], 16)
            slot = int(re.search(r'(?m)^([0-9a-f]+)\s+\S+\s+R_PPC64_GLOB_DAT', self.read('-rW'))[1], 16)
            self.assertEqual(address + field + relative, slot)


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ThirdOpenY(name) for name in loader.getTestCaseNames(ThirdOpenY)
                              if name.startswith('test_y'))


if __name__ == '__main__':
    unittest.main()
