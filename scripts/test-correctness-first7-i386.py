#!/usr/bin/env python3
"""i386 weak zero resolution and locally fixed SIZE32 (F1521/F1522)."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()

class I386(Audit):
    def library(self):
        obj = self.obj('library', '.text\n.globl callee\n.type callee,@function\n.size callee,1\ncallee: ret\n.data\n.globl arr\n.type arr,@object\n.size arr,40\narr: .long 1\n.zero 36\n', target='i386-linux-gnu')
        result, image = self.link('bald', [obj], ['-m', 'elf_i386', '-shared'], output='libarr.so', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return image

    def test_nopie_undefined_weak_words_and_direct_got(self):
        library = self.library()
        for code in ('ret', 'call 1f\n1: pop %ebx\naddl $_GLOBAL_OFFSET_TABLE_+[.-1b],%ebx\nmovl $wk,%eax\nmovl wk@GOT(%ebx),%eax\nret'):
            obj = self.obj('weak', '.globl _start\n.text\n_start: ' + code + '\n.data\n.long wk\n.long wk+8\n.weak wk\n', target='i386-linux-gnu')
            flags = ['-m', 'elf_i386', '-no-pie', '-dynamic-linker', '/lib/ld-linux.so.2']
            for reference in (True, False):
                result, image = self.link('bald', [obj, library], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                parsed = elf(image)
                self.assertEqual(struct.unpack('<II', parsed['sections']['.data'][1][:8]), (0, 8))
                self.assertNotIn(' wk', self.checked(['readelf', '-rW', '--dyn-syms', image]).decode())
            self.compare('bald', [obj, library], flags)
            self.compare('bald', [obj, library], flags)

    def test_got_only_nopie_weak_still_uses_loader(self):
        library = self.library()
        obj = self.obj('got', '.globl _start\n.text\n_start: call 1f\n'
                       '1: pop %ebx\naddl $_GLOBAL_OFFSET_TABLE_+[.-1b],%ebx\n'
                       'movl wk@GOT(%ebx),%eax\nret\n.weak wk\n', target='i386-linux-gnu')
        flags = ['-m', 'elf_i386', '-no-pie', '-dynamic-linker', '/lib/ld-linux.so.2']
        for reference in (True, False):
            result, image = self.link('bald', [obj, library], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            records = self.checked(['readelf', '-rW', '--dyn-syms', image]).decode()
            self.assertIn('R_386_GLOB_DAT', records)
            self.assertIn(' wk', records)
        self.compare('bald', [obj, library], flags)

    def test_copy_size32_is_static_under_z_text(self):
        library = self.library()
        obj = self.obj('size', '.globl _start\n.text\n_start: movl $arr@SIZE,%eax\nmovl arr,%ecx\nret\n.data\n.long arr@SIZE\n', target='i386-linux-gnu', flags=('-fno-integrated-as',))
        flags = ['-m', 'elf_i386', '-no-pie', '-z', 'text', '-dynamic-linker', '/lib/ld-linux.so.2']
        for reference in (True, False):
            result, image = self.link('bald', [obj, library], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed = elf(image)
            self.assertEqual(parsed['sections']['.text'][1][:5], b'\xb8\x28\0\0\0')
            self.assertEqual(parsed['sections']['.data'][1][:4], b'\x28\0\0\0')
            relocations = self.checked(['readelf', '-rW', image]).decode()
            self.assertIn('R_386_COPY', relocations)
            self.assertNotIn('R_386_SIZE32', relocations)
        self.compare('bald', [obj, library], flags)
        self.compare('bald', [obj, library], flags)

    def test_canonical_plt_size32_is_static_under_z_text(self):
        library = self.library()
        obj = self.obj('plt-size', '.globl _start\n.text\n_start: movl $callee@SIZE,%eax\nmovl $callee,%edx\ncall callee\nret\n.data\n.long callee@SIZE\n.long callee\n',
                       target='i386-linux-gnu', flags=('-fno-integrated-as',))
        flags = ['-m', 'elf_i386', '-no-pie', '-z', 'text', '-dynamic-linker', '/lib/ld-linux.so.2']
        for reference in (True, False):
            result, image = self.link('bald', [obj, library], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed = elf(image)
            self.assertEqual(parsed['sections']['.text'][1][:5], b'\xb8\x01\0\0\0')
            self.assertEqual(parsed['sections']['.data'][1][:4], b'\x01\0\0\0')
            self.assertNotIn('R_386_SIZE32', self.checked(['readelf', '-rW', image]).decode())
        self.compare('bald', [obj, library], flags)
        self.compare('bald', [obj, library], flags)

if __name__ == '__main__':
    unittest.main()
