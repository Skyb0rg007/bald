#!/usr/bin/env python3
"""Real ELF objects for the frozen F1660--F1671 repair scope."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()
REFERENCE = os.environ.get('BALD_REFERENCE_LLD', 'ld.lld')

class Repairs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.linker = self.root / 'ld.lld'
        self.linker.symlink_to(BINARY)

    def run_tool(self, *args):
        p = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        if any(str(arg).startswith('--symbol-ordering-file') for arg in args):
            self.assertNotIn('no section defines', p.stderr)
        return p.stdout

    def object(self, source, name='a'):
        (self.root / (name+'.s')).write_text(source)
        self.run_tool('as', name+'.s', '-o', name+'.o')
        return name+'.o'

    def pair(self, objects, script=None, flags=(), gnu=False):
        linker_path = self.linker
        if gnu:
            linker_path = self.root/'ld'
            if not linker_path.exists():
                linker_path.symlink_to(BINARY)
        args = list(objects)+list(flags)
        if script is not None:
            (self.root/'s.ld').write_text(script)
            args += ['-T', 's.ld']
        result = []
        for linker, name in [('ld' if gnu else REFERENCE, 'reference'), (linker_path, 'candidate')]:
            self.run_tool(linker, *args, '-o', name)
            fresh = (self.root/name).read_bytes()
            self.run_tool(linker, *args, '-o', name)
            self.assertEqual(fresh, (self.root/name).read_bytes())
            result.append(name)
        return result

    def symbols(self, image):
        return {m[3]: (int(m[1],16), m[2]) for line in self.run_tool('nm', image).splitlines()
                if (m := re.fullmatch(r'([0-9a-f]+)\s+(\w)\s+(\S+)', line))}

    def test_f1660_overwrite_rank(self):
        obj = self.object('.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .rodata,"a"\n.byte 1\n.data\n.quad 1\n.bss\n.zero 100\n')
        for name in ['.data','.rodata']:
            for image in self.pair([obj], 'OVERWRITE_SECTIONS { '+name+' : { *('+name+') } }'):
                rows = self.run_tool('objdump','-h',image)
                addresses = {m[1]: int(m[3],16) for line in rows.splitlines()
                             if (m := re.match(r'\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)',line))}
                self.assertLess(addresses[name],addresses['.bss'])
                self.run_tool(self.root/image)

    def test_f1661_adjacent_note_group(self):
        obj = self.object('.globl _start\n_start: ret\n'+''.join(
            '.section .note.'+name+',"a",@note\n.balign 4\n.long 4,4,1\n.asciz "GNU"\n.long 0\n' for name in ['a','b']))
        for gnu in [False, True]:
            for image in self.pair([obj], 'SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .note.a : { *(.note.a) } .text : { *(.text) } }', gnu=gnu):
                self.assertEqual(self.run_tool('readelf','-lW',image).count('NOTE'),1)


    def test_f1662_discard_assignments(self):
        obj = self.object('.globl _start\n_start: mov $60,%eax\nmov $k,%edi\nsyscall\n.section .junk,"a"\n.byte 1\n')
        for assignment in ['k = 0x55;', 'PROVIDE(k = 0x55);', 'HIDDEN(k = 0x55);']:
            for image in self.pair([obj], 'SECTIONS { . = 0x400000; .text : { *(.text) } /DISCARD/ : { *(.junk) '+assignment+' } }'):
                self.assertEqual(self.symbols(image)['k'][0], 0)
                self.run_tool(self.root/image)

    def test_f1663_own_load_region(self):
        obj = self.object('.globl _start\n_start: ret\n.section .d1,"aw"\n.byte 1,2,3\n.section .d2,"aw"\n.balign 8\n.quad 5\n.section .d3,"aw"\n.byte 7\n')
        for address in ['0x8010', '0x8104']:
            images = self.pair([obj], 'MEMORY { R (rwx) : ORIGIN = 0x8000, LENGTH = 0x2000 } SECTIONS { .text : { *(.text) } > R .a : { *(.d1) } > R .n 0x8040 : { . += 0x10; } > R .b '+address+' : { *(.d2) } > R AT> R .c : { *(.d3) } > R lb = LOADADDR(.b); ac = ADDR(.c); }')
            a,b = map(self.symbols, images)
            for key in ['lb','ac']:
                self.assertEqual(a[key],b[key],key)

    def test_f1664_implicit_region_delta(self):
        obj = self.object('.globl _start\n_start: ret\n.section .d1,"aw"\n.byte 1,2,3\n.section .d2,"aw"\n.balign 8\n.quad 5\n.section .d3,"aw"\n.byte 7\n')
        images = self.pair([obj], 'MEMORY { R (rwx) : ORIGIN = 0x100000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > R .a : AT(0x180000) { *(.d1) } .b : { *(.d2) } > R .c : { *(.d3) } lb = LOADADDR(.b); lc = LOADADDR(.c); }')
        a,b = map(self.symbols, images)
        for key in ['lb','lc']:
            self.assertEqual(a[key],b[key],key)

    def test_f1665_loadaddr_absolute(self):
        obj = self.object('.globl _start\n_start: ret\n.data\n.quad 1\n')
        for image in self.pair([obj], 'SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } x = (. ? LOADADDR(.data) : 0); }', ['-pie']):
            self.assertEqual(self.symbols(image)['x'][1], 'A')

    def test_f1666_headers_unmapped(self):
        obj = self.object('.globl _start\n_start: ret\n.data\n.quad 1\n')
        for flags in [[], ['-pie']]:
            for image in self.pair([obj], 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } x = SIZEOF_HEADERS; }', flags):
                self.assertNotIn('PHDR', self.run_tool('readelf','-lW',image))

    def test_f1667_align_end_sentinel(self):
        obj = self.object('.globl _start\n_start: ret\nnop\nnop\n.data\n.quad 1\n.bss\n.zero 40\n')
        images = self.pair([obj], 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) . += 1; } .bss : { *(.bss) } x = ALIGN(. - 0x30, 8); }')
        a,b = map(self.symbols, images)
        self.assertEqual(a['x'], b['x'])

    def test_f1668_notext_tags(self):
        obj = self.object('.globl f\nf: ret\n')
        for flags in [['-shared'], ['-pie','-e','f']]:
            for image in self.pair([obj], flags=flags+['-z','notext']):
                self.assertEqual(self.run_tool('readelf','-dW',image).count('TEXTREL'), 2)

    def test_f1669_constructor_order(self):
        obj = self.object('.globl _start\n_start: ret\n.section .init_array,"aw",@init_array\n.globl ia1\nia1: .quad 1\n')
        other = self.object('.section .init_array,"aw",@init_array\n.globl ia2\nia2: .quad 2\n','b')
        (self.root/'order').write_text('ia2\n')
        for image in self.pair([obj,other],flags=['--symbol-ordering-file=order']):
            symbols = self.symbols(image)
            self.assertLess(symbols['ia2'][0],symbols['ia1'][0])

    def test_f1670_common_order(self):
        obj = self.object('.globl _start\n_start: ret\n.comm ca,8,8\n.comm cb,8,8\n.comm cc,8,8\n')
        (self.root/'order').write_text('cc\nca\n')
        for flags, names in [([],['ca','cb','cc']), (['--symbol-ordering-file=order'],['cc','ca','cb'])]:
            for image in self.pair([obj],flags=flags):
                symbols = self.symbols(image)
                self.assertEqual(sorted(names,key=lambda n:symbols[n][0]), names)

    def test_f1671_unique_start_stop(self):
        a = self.object('.globl _start\n_start: lea __start_ks(%rip),%rax\nlea __stop_ks(%rip),%rax\nret\n.section ks,"a"\n.quad 1\n')
        b = self.object('.section ks,"a"\n.quad 2\n','b')
        for gnu in [False, True]:
            for image in self.pair([a,b],flags=['--unique'],gnu=gnu):
                symbols = self.symbols(image)
                self.assertGreater(symbols['__start_ks'][0],0)
                self.assertEqual(symbols['__stop_ks'][0]-symbols['__start_ks'][0],8)

if __name__ == '__main__':
    unittest.main()
