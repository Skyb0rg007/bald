#!/usr/bin/env python3
"""F205/F206/F207 image-byte and retained-layout checks; no Darwin runtime."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
sys.argv.insert(1, BINARY)
spec = importlib.util.spec_from_file_location('followup', Path(__file__).with_name('test-macho-link-followup.py'))
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)

class Contracts(f.Followup):
    def test_f205_interior_empty_and_namespace_strings(self):
        for arch in f.ARCHES:
            objects = [self.cc(arch, '.section __TEXT,__cstring,cstring_literals\nLstr:.asciz "prefix-suffix"\n.asciz ""\n'
                               '.data\n.globl _p,_q,_empty\n_p:.quad Lstr\n_q:.quad Lstr+7\n_empty:.quad Lstr+13\n.subsections_via_symbols\n'),
                       self.cc(arch, '.section __TEXT,__other,cstring_literals\nLstr:.asciz "prefix-suffix"\n'
                               '.data\n.globl _other\n_other:.quad Lstr\n.subsections_via_symbols\n')]
            def check(path, reference=False):
                image = f.Image(path)
                def string(pointer, expected):
                    address = image.read(image.symbols[pointer])
                    actual = bytes(image.read(address+i, '<B') for i in range(len(expected)))
                    self.assertEqual(actual, expected)
                    return address
                p = string('_p', b'prefix-suffix\0')
                self.assertEqual(string('_q', b'suffix\0'), p+7)
                string('_empty', b'\0')
                other = string('_other', b'prefix-suffix\0')
                if not reference: self.assertNotEqual(other, p)
            for flags in ([], ['-dead_strip'], ['--icf=all']):
                for reference in (True, False):
                    check(self.link(arch, objects, flags, reference=reference), reference)
            for _ in range(2): check(self.link(arch, objects, cache=True))
            extra = self.cc(arch, '.data\n.globl _new\n_new:.space 8192\n')
            check(self.link(arch, [extra, *objects], cache=True))

    def test_f206_implicit_fde_follows_moved_function(self):
        # Force DWARF rather than compact unwind; x86 assembler resolves the
        # FDE's pc_begin without emitting a relocation.
        arch = 'x86_64'
        obj = self.cc(arch, '.text\n.globl _f,_g\n_f:\n.cfi_startproc\n.cfi_escape 0x0f,0x02,0x77,0x00\nret\n.cfi_endproc\n'
                      '_g:\n.cfi_startproc\nnop\nret\n.cfi_endproc\n.subsections_via_symbols\n')
        order = self.directory / 'order'
        order.write_text('_g\n_f\n')
        def check(path):
            image = f.Image(path)
            start, size, offset = image.sections['__TEXT','__eh_frame']
            data = image.data[offset:offset+size]
            cies, targets = {}, []
            at = 0
            while at+8 <= len(data):
                length, cie = struct.unpack_from('<II', data, at)
                if length == 0: break
                end = at+4+length
                self.assertLessEqual(end, len(data))
                if cie == 0:
                    # LLVM emits zR CIEs here, with pcrel sdata4.
                    body = data[at+8:end]
                    self.assertIn(b'zR\0', body)
                    cies[at] = body[-1] if body[-1] in (0x10,0x1b) else 0x10
                else:
                    self.assertIn(at+4-cie, cies)
                    # Darwin assembler's default encoding is pcrel absptr.
                    width = 8 if cies[at+4-cie] == 0x10 else 4
                    value = int.from_bytes(data[at+8:at+8+width], 'little', signed=True)
                    targets.append(start+at+8+value)
                at = end
            self.assertIn(image.symbols['_f'], targets)
            self.assertIn(image.symbols['_g'], targets)
        for reference in (True, False):
            check(self.link(arch, [obj], ['-order_file', order], reference=reference))
        for _ in range(2): check(self.link(arch, [obj], ['-order_file', order], cache=True))
        extra = self.cc(arch, '.text\n.globl _extra\n_extra:.space 4096,0x90\nret\n')
        check(self.link(arch, [extra,obj], ['-order_file', order], cache=True))

    def test_f207_zerofill_growth_has_no_file_payload(self):
        for arch in f.ARCHES:
            previous = None
            for amount in (16, 131072, 8):
                obj = self.cc(arch, '.text\n.globl _f\n_f:ret\n.data\n.globl _value\n_value:.quad 0x12345678\n'
                              f'.zerofill __DATA,__bss,_zero,{amount},4\n'
                              f'.comm _common,{amount},5\n.tbss _tls,{amount},4\n'
                              '.section __LATER,__payload,regular\n.globl _later\n_later:.quad 0xabcdef\n')
                stable = self.directory / 'zerofill.o'
                stable.write_bytes(obj.read_bytes())
                obj = stable
                for reference, cache in ((True,False),(False,False),(False,True)):
                    path = self.link(arch, [obj], reference=reference, cache=cache)
                    image = f.Image(path)
                    self.assertEqual(image.read(image.symbols['_value']), 0x12345678)
                    self.assertEqual(image.read(image.symbols['_later']), 0xabcdef)
                    zero, size, offset = image.sections['__DATA','__bss']
                    self.assertGreaterEqual(size, amount)
                    self.assertEqual(offset, 0)
                    at = 32
                    segments = []
                    for _ in range(struct.unpack_from('<I', image.data, 16)[0]):
                        cmd, length = struct.unpack_from('<II', image.data, at)
                        if cmd == 0x19:
                            name = image.data[at+8:at+24].rstrip(b'\0')
                            addr, memsz, off, filesz = struct.unpack_from('<4Q', image.data, at+24)
                            self.assertLessEqual(filesz, memsz)
                            self.assertLessEqual(off+filesz, len(image.data))
                            if name == b'__DATA':
                                self.assertGreaterEqual(addr+memsz,zero+size)
                                self.assertLessEqual(addr+filesz, (zero+16383)//16384*16384)
                            if filesz: segments.append((off,off+filesz))
                        at += length
                    segments.sort()
                    self.assertTrue(all(a[1] <= b[0] for a,b in zip(segments,segments[1:])))
                    if not reference and not cache:
                        if previous is not None: self.assertLess(abs(len(image.data)-previous), 4096)
                        previous = len(image.data)

if __name__ == '__main__':
    suite = unittest.TestSuite(Contracts(name) for name in unittest.defaultTestLoader.getTestCaseNames(Contracts) if name.startswith(('test_f205_', 'test_f206_', 'test_f207_')))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(not result.wasSuccessful())
