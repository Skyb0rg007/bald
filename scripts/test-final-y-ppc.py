#!/usr/bin/env -S uv run --managed-python --script
"""Final eleven Y findings: cross-format output and compatibility contracts."""
import struct
import unittest
from script_support import load_script
from reference_lld import reference_lld

base = load_script('test-cataloged-options.py', 'final_y_base')


class FinalY(base.CatalogedOptions):
    def dump(self, section):
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out'])
        return (self.root / 'section.bin').read_bytes()

    def test_final_Y17_5_ppc_attributes(self):
        for target, endian in [('powerpc64-linux-gnu', '>'), ('powerpc64le-linux-gnu', '<')]:
            objects = []
            # Build the nested GNU attributes directly; clang's integrated
            # assembler does not implement .gnu_attribute on every target.
            for i, value in enumerate([1, 5]):
                attrs = b'A' + struct.pack(endian + 'I', 15) + b'gnu\0' + b'\1' + struct.pack(endian + 'I', 7) + bytes([4, value])
                objects.append(self.obj(f'attr{i}', '.text\n'
                    '.section .gnu.attributes,"",@progbits\n.byte ' +
                    ','.join(map(str, attrs)) + '\n', target))
            for flags in [[], ['-r']]:
                self.run_tool([self.root / 'bald', '-o', 'out', *flags, *objects])
                data = self.dump('.gnu.attributes')
                self.assertEqual(data[0], ord('A'))
                self.assertEqual(struct.unpack_from(endian + 'I', data, 1)[0], len(data) - 1)
                self.assertEqual(data[-2:], bytes([4, 5]))

    def test_final_Y17_6_v1_script_alias(self):
        obj = self.obj('descriptor', '.abiversion 1\n.text\n.globl _start\n'
                       '_start: bl alias\nnop\n.globl code\ncode: blr\n'
                       '.section .opd,"aw",@progbits\n.p2align 3\n.globl sf\n'
                       '.type sf,@function\nsf: .quad code, .TOC., 0\n', 'powerpc64-linux-gnu')
        (self.root / 's.ld').write_text('alias = sf;')
        self.run_tool([self.root / 'bald', '-o', 'out', obj, '-T', 's.ld'])
        symbols = self.run_tool(['llvm-nm', '-n', 'out']).stdout
        addresses = {line.split()[-1]: int(line.split()[0], 16)
                     for line in symbols.splitlines() if len(line.split()) == 3}
        instruction = struct.unpack_from('>I', self.dump('.text'))[0]
        displacement = instruction & 0x3fffffc
        if displacement & 0x2000000:
            displacement -= 0x4000000
        self.assertEqual(addresses['_start'] + displacement, addresses['code'])

    def test_final_Y17_7_script_toc(self):
        obj = self.obj('toc', '.abiversion 2\n.text\n.globl _start\n_start:\n'
                       'addis 3, 2, value@toc@ha\naddi 3, 3, value@toc@l\nblr\n'
                       '.data\n.globl value\nvalue: .quad 7\n', 'powerpc64le-linux-gnu')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x100000; .text : { *(.text) } '
                                      '.data : { *(.data) } .got : { *(.got) } .TOC. = ADDR(.data) + 0x100; }')
        self.run_tool([self.root / 'bald', '-o', 'out', obj, '-T', 's.ld'])
        hi, lo = struct.unpack_from('<II', self.dump('.text'))
        self.assertEqual((struct.unpack('<h', struct.pack('<H', hi & 0xffff))[0] << 16) + struct.unpack('<h', struct.pack('<H', lo & 0xffff))[0], -0x100)
        for linker in [reference_lld('ld.lld'), self.root / 'ld.lld']:
            result = self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('.TOC.', result.stderr)

    def test_final_Y17_9_dynamic_dtprel(self):
        obj = self.obj('tlsword', '.abiversion 2\n.section .tdata,"awT",@progbits\n'
                       '.globl gd\n.type gd,@tls_object\ngd: .quad 7\n'
                       '.data\n.quad gd@dtprel+8, .TOC.\n', 'powerpc64le-linux-gnu')
        self.run_tool([self.root / 'bald', '-shared', '-o', 'out', obj])
        self.assertIn('R_PPC64_DTPREL64', self.read('-rW'))
        self.assertRegex(self.read('-rW'), r'gd\s+\+\s+8')
        self.assertRegex(self.read('-sW'), r'LOCAL\s+DEFAULT\s+\d+\s+\.TOC\.')
        self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', '--defsym=.TOC.=123'])
        self.assertRegex(self.read('-sW'), r'GLOBAL\s+DEFAULT\s+ABS\s+\.TOC\.')


if __name__ == '__main__':
    unittest.main()
