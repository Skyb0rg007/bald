#!/usr/bin/env python3
"""MinGW argument grammar, resource slots and deferred relocation geometry."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe
from reference_lld import reference_lld


class PE(Audit):
    def setUp(self):
        super().setUp()
        (self.root/'ld').symlink_to(self.binary)

    def image(self, objects, flags=(), reference=False, lld=False, output='out.exe', success=True):
        driver = (reference_lld('ld.lld') if lld else 'x86_64-w64-mingw32-ld') if reference else self.root/('ld.lld' if lld else 'ld')
        result = self.tool([driver, *([] if reference else ['--no-fork', '--threads=1']), '-m', 'i386pep', '-e', 'mainCRTStartup', *flags, *objects, '-o', self.root/output])
        self.assertEqual(result.returncode == 0, success, result.stderr.decode())
        return self.root/output

    def entry(self, size=8):
        return self.obj('entry', '.globl mainCRTStartup\n.text\nmainCRTStartup:ret\n.data\n.quad mainCRTStartup\n.space '+str(size)+'\n', 'x86_64-w64-mingw32')

    def test_f1326_mingw_single_dash_operands(self):
        obj = self.entry()
        for option, value in [('Map', 'chosen.map'), ('entry', 'mainCRTStartup'), ('subsystem', 'console'), ('stack', '0x200000'), ('heap', '0x200000'), ('pdb', 'chosen.pdb')]:
            for joined in [True, False]:
                with self.subTest(option=option, joined=joined):
                    flags = ['-'+option+'='+value] if joined else ['-'+option, value]
                    for reference in [True, False]:
                        image = self.image([obj], flags, reference, True)
                        self.assertTrue(Pe(image).sections)
                        if option == 'Map':
                            self.assertTrue((self.root/value).is_file())
                            (self.root/value).unlink()

    def test_f1407_deferred_reloc_uses_highest_end(self):
        obj = self.entry(0x4ff0)
        flags = ['--image-base=0x140000000', '--section-start=.text=0x140008000', '--section-start=.data=0x140003000', '--section-start=.idata=0x140009000']
        relocation_rvas = []
        for reference in [True, False]:
            image = Pe(self.image([obj], flags, reference))
            relocation_rvas.append(image.sections[b'.reloc'][1])
            ranges = sorted((rva, rva+size, name) for name, (size,rva,_,_) in image.sections.items())
            for left, right in zip(ranges, ranges[1:]):
                self.assertLessEqual(left[1], right[0], ranges)
            self.assertGreaterEqual(image.sections[b'.reloc'][1], 0x9000)

    def test_f1414_reloc_explicit_address_and_overlap(self):
        obj = self.entry()
        for rva in [0x8000, 0x20000]:
            flags = ['--image-base=0x140000000', '--section-start=.reloc='+hex(0x140000000+rva)]
            for reference in [True, False]:
                image = Pe(self.image([obj], flags, reference))
                self.assertEqual(image.sections[b'.reloc'][1], rva)
                self.assertEqual(image.directory(5)[0], rva)
                sites = image.rebase(0x10000)
                self.assertTrue(sites)
        for address in [0x140000000, 0x140001001, 0x240000000, 0x140001000]:
            flags = ['--image-base=0x140000000', '--section-start=.reloc='+hex(address)]
            self.image([obj], flags, success=False)

    def test_f1414_small_alignment_reloc_does_not_truncate_later_sections(self):
        obj = self.entry()
        flags = ['--image-base=0x140000000', '--section-alignment=0x200', '--file-alignment=0x200',
                 '--section-start=.text=0x140002000', '--section-start=.data=0x140004000',
                 '--section-start=.reloc=0x140001000']
        for reference in [True, False]:
            image = Pe(self.image([obj], flags, reference))
            self.assertEqual(image.sections[b'.reloc'][1], 0x1000)
            self.assertEqual(image.integer(0x4000), image.base + 0x2000)
            image.rebase(0x10000)
            self.assertEqual(image.integer(0x4000), image.base + 0x2000)

    def strings(self, path):
        image = Pe(path)
        root, _ = image.directory(2)
        def child(directory, key):
            named, ids = struct.unpack_from('<HH', image.memory, directory+12)
            for i in range(named+ids):
                name, offset = struct.unpack_from('<II', image.memory, directory+16+i*8)
                if name == key:return root+(offset & 0x7fffffff)
            raise AssertionError((directory,key))
        directory = child(root, 6)
        result = {}
        named, ids = struct.unpack_from('<HH', image.memory, directory+12)
        for i in range(named+ids):
            block, offset = struct.unpack_from('<II', image.memory, directory+16+i*8)
            entry = child(root+(offset & 0x7fffffff), 1033)
            rva, size = struct.unpack_from('<II', image.memory, entry)
            at = rva
            for slot in range(16):
                length = image.integer(at, 2); at += 2
                value = bytes(image.memory[at:at+length*2]).decode('utf-16-le');at += length*2
                if value:result[(block-1)*16+slot] = value
            self.assertEqual(at, rva+size)
        return result

    def test_f1413_disjoint_string_slots_merge_only_in_gnu(self):
        obj = self.entry()
        inputs = []
        for number, content in enumerate(['1 "first" 2 "second"', '3 "third" 17 "next block"', '4 "fourth"']):
            source = self.root/f'r{number}.rc';source.write_text('LANGUAGE 9, 1\nSTRINGTABLE { '+content+' }\n')
            target = source.with_suffix('.o')
            self.checked(['x86_64-w64-mingw32-windres', source, '-o', target]);inputs.append(target)
        for reference in [True, False]:
            selected = [inputs[0], inputs[2]] if reference else inputs
            image = self.image([obj, *selected], reference=reference)
            expected = {1:'first',2:'second',4:'fourth'} if reference else {1:'first',2:'second',3:'third',4:'fourth',17:'next block'}
            self.assertEqual(self.strings(image), expected)
        self.image([obj, *inputs], reference=True, lld=True, success=False)
        self.image([obj, *inputs], lld=True, success=False)
        self.image([obj, inputs[0], inputs[0]], success=False)


if __name__ == '__main__':
    PE.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
