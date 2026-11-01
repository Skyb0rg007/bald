#!/usr/bin/env -S uv run --managed-python --script
"""Fifth ten cataloged repairs, retaining the earlier 32 reference guards."""
import os
from pathlib import Path
import re
import shutil
import struct
import unittest
from script_support import load_script

previous = load_script('test-fourth-cataloged-ten.py', 'fourth_cataloged_ten')
base = previous.base


class FifthTen(previous.FourthTen):
    def test_fifth_X8_18_lld_script_literals(self):
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            for literal, expected in [('010', 10), ('019', 19), ('01K', 1024), ('10K', 10240), ('1m', 1 << 20), ('0x1f', 31)]:
                for form in ['script', 'defsym']:
                    (self.root / 's.ld').write_text(f'value = {literal} + 1;')
                    args = ['-T', 's.ld'] if form == 'script' else [f'--defsym=value={literal}+1']
                    self.run_tool([linker, '-o', 'out', 'entry.o', *args])
                    self.assertEqual(self.symbols()['value'], expected + 1)
            for literal in ['101b', '17o', '0x10K', '$10', '1G', '0x', '0b101']:
                (self.root / 's.ld').write_text(f'value = {literal};')
                result = self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 's.ld'], success=False)
                self.assertNotEqual(result.returncode, 0, literal)
        self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', '--defsym=value=010+1'])
        self.assertEqual(self.symbols()['value'], 9)

    def padding_obj(self, target):
        instruction = 'nop' if target.startswith('aarch64') else '.byte 0x90'
        obj = self.obj('padding', f'.text\n.globl _start\n_start: {instruction}\n'
                       f'.section .text.extra,"ax",@progbits\n{instruction}\n', target)
        (self.root / 's.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) '
                                      '. = ALIGN(32); *(.text.extra) } }')
        return obj

    def test_fifth_Y21_2_aarch64_zero_padding(self):
        obj = self.padding_obj('aarch64-linux-gnu')
        reference = os.environ.get('BALD_REFERENCE_AARCH64_GNU_LD') or shutil.which('aarch64-linux-gnu-ld')
        for linker in ([reference] if reference else []) + [self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'])
            self.assertEqual(self.dump('.text')[4:32], bytes(28))

    def test_fifth_Y21_2_x64_lld_trap_padding(self):
        obj = self.padding_obj('x86_64-linux-gnu')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'])
            self.assertEqual(self.dump('.text')[1:32], b'\xcc' * 31)
        self.run_tool([self.root / 'bald', '-o', 'out', obj, '-T', 's.ld'])
        self.assertNotEqual(self.dump('.text')[1:32], b'\xcc' * 31)
        self.env['BALD_CACHE'] = str(self.root / 'link.cache')
        for count in [8, 16]:
            grow = self.obj('grow', '.section .text.start,"ax",@progbits\n'
                            '.globl _start\n.type _start,@function\n_start:\n'
                            f'.rept {count}\nnop\n.endr\nret\n.size _start,.-_start\n'
                            '.section .text.other,"ax",@progbits\n.p2align 6\n'
                            '.globl other\n.type other,@function\nother: ret\n.size other,.-other\n')
            self.run_tool([self.root / 'ld.lld', '--incremental', '--stats', '-o', 'out', grow])
        warm = (self.root / 'out').read_bytes()
        self.env['BALD_CACHE'] = 'off'
        self.run_tool([self.root / 'ld.lld', '--incremental', '-o', 'out', grow])
        self.assertEqual(warm, (self.root / 'out').read_bytes())

    def test_fifth_Y21_9_raw_nobits_in_code_zero(self):
        obj = self.obj('zeros', '.text\n.globl _start\n_start: ret\n.bss\n.zero 16\n')
        (self.root / 's.ld').write_text('SECTIONS { .text : { *(.text) *(.bss) } }')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld', '--oformat=binary'])
            self.assertEqual((self.root / 'out').read_bytes(), b'\xc3' + bytes(16))
            for options in [[], ['-r']]:
                self.run_tool([linker, *options, '-o', 'out', obj, '-T', 's.ld'])
                self.assertEqual(self.dump('.text'), b'\xc3' + bytes(16))
        self.env['BALD_CACHE'] = str(self.root / 'zero.cache')
        for count in [1, 2]:
            obj = self.obj('zeros', '.text\n.globl _start\n_start:\n'
                           f'.rept {count}\nnop\n.endr\nret\n.bss\n.zero 16\n')
            self.run_tool([self.root / 'bald', '--incremental', '-o', 'out', obj, '-T', 's.ld'])
            self.assertEqual(self.dump('.text')[-16:], bytes(16))
        warm, addresses = self.dump('.text'), self.symbols()
        self.env['BALD_CACHE'] = 'off'
        self.run_tool([self.root / 'bald', '--incremental', '-o', 'out', obj, '-T', 's.ld'])
        self.assertEqual(warm, self.dump('.text'))
        self.assertEqual(addresses, self.symbols())

    def test_fifth_Y21_13_script_only_tbss_tls_flag(self):
        (self.root / 's.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                      '.tbss : { . += 0x20; } }')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 's.ld'])
            self.assertRegex(self.read('-SW'), r'\.tbss\s+NOBITS\s+.*\sWAT\s')

    def test_fifth_Y21_14_local_script_visibility(self):
        (self.root / 's.ld').write_text('HIDDEN(hidden_value = 7); PROVIDE_HIDDEN(provided_value = 9);')
        obj = self.obj('uses', '.data\n.quad provided_value\n')
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', obj, '-T', 's.ld'])
            for name in ['hidden_value', 'provided_value']:
                self.assertRegex(self.read('-sW'), rf'LOCAL\s+DEFAULT\s+ABS\s+{name}')

    def test_fifth_Y20_5_i386_lld_base(self):
        obj = self.obj('i386', '.text\n.globl _start\n_start: ret\n', 'i386-linux-gnu')
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj])
            loads = re.findall(r'LOAD\s+\S+\s+(0x[0-9a-f]+)', self.read('-lW'))
            self.assertEqual(int(loads[0], 16), 0x400000)
            self.run_tool([linker, '-o', 'out', obj, '--image-base=0x500000'])
            self.assertEqual(int(re.search(r'LOAD\s+\S+\s+(0x[0-9a-f]+)', self.read('-lW'))[1], 16), 0x500000)
        self.run_tool([self.root / 'bald', '-o', 'out', obj])
        self.assertEqual(int(re.search(r'LOAD\s+\S+\s+(0x[0-9a-f]+)', self.read('-lW'))[1], 16), 0x8048000)

    def test_fifth_Y8_9_macho_partial_define_common(self):
        obj = self.obj('common', '.comm _common,24,4\n', 'x86_64-apple-macos')
        # LLD's Mach-O driver does not implement -r. Verify the resulting
        # section and nlist contract directly, including the ordinary -r control.
        self.run_tool([self.root / 'ld64.lld', '-platform_version', 'macos', '11', '11', '-r', '-arch', 'x86_64', '-o', 'out', obj])
        plain = self.run_tool(['llvm-nm', '-m', 'out']).stdout
        self.assertIn('(common)', plain)
        self.run_tool([self.root / 'ld64.lld', '-platform_version', 'macos', '11', '11', '-r', '-d', '-arch', 'x86_64', '-o', 'out', obj])
        symbols = self.run_tool(['llvm-nm', '-m', 'out']).stdout
        self.assertIn('(__DATA,__common)', symbols)
        self.assertNotIn('(common)', symbols)
        other = self.obj('common2', '.comm _common,40,5\n.comm _second,8,3\n',
                         'x86_64-apple-macos')
        self.run_tool([self.root / 'ld64.lld', '-platform_version', 'macos', '11', '11', '-r', '-d', '-arch', 'x86_64',
                       '-o', 'out', obj, other])
        symbols = self.run_tool(['llvm-nm', '-m', 'out']).stdout
        self.assertEqual(symbols.count('external _common'), 1)
        self.assertNotIn('(common)', symbols)
        headers = self.run_tool(['llvm-objdump', '--macho', '--section-headers', 'out']).stdout
        self.assertIn('__common', headers)
        details = self.run_tool(['llvm-readobj', '--sections', 'out']).stdout
        self.assertRegex(details, r'(?s)Name: __common.*?Size: 0x30.*?Alignment: 5')
        strong = self.obj('strong', '.data\n.globl _common\n_common: .quad 7\n',
                          'x86_64-apple-macos')
        self.run_tool([self.root / 'ld64.lld', '-platform_version', 'macos', '11', '11', '-r', '-d', '-arch', 'x86_64',
                       '-o', 'out', obj, other, strong])
        self.assertRegex(self.run_tool(['llvm-nm', '-m', 'out']).stdout,
                         r'\(__DATA,__data\).*external _common')

    def test_fifth_Y7_9_lld_unterminated_merge_strings(self):
        for width, body in [(1, '.ascii "unterminated"'), (2, '.short 0x4100')]:
            obj = self.obj('strings', f'.section .rodata.str,"aMS",@progbits,{width}\n{body}\n')
            for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
                result = self.run_tool([linker, '-o', 'out', 'entry.o', obj], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('terminat', result.stderr.lower())
            self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', obj])

    def test_fifth_Y17_9_ppc64_lld_neutral_abi(self):
        obj = self.obj('ppc64', '.text\n.globl _start\n_start: blr\n', 'powerpc64-linux-gnu')
        data = bytearray((self.root / obj).read_bytes())
        struct.pack_into('>I', data, 48, 0)
        (self.root / obj).write_bytes(data)
        for linker in [base.REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj])
            output = (self.root / 'out').read_bytes()
            self.assertEqual(struct.unpack_from('>I', output, 48)[0] & 3, 2)


if __name__ == '__main__':
    unittest.main()
