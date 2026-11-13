#!/usr/bin/env -S uv run --managed-python --script
"""Executable and object-level regressions for the first unresolved Y findings."""
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import require_gnu_ld, require_linux_x86_64


BINARY = Path(sys.argv.pop(1)).resolve()


class FirstY(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-first-y-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        for mode in ['bald', 'ld.lld', 'ld64.lld']:
            (self.root / mode).symlink_to(BINARY)

    def run_tool(self, args, success=True):
        if str(args[0]) == 'ld':
            require_gnu_ld(self)
        if args[0] == 'readelf' and not shutil.which('readelf'):
            args = [shutil.which('greadelf') or 'llvm-readelf', *args[1:]]
        if Path(args[0]).parent == self.root:
            args = [args[0], '--no-fork', '--threads=1', *args[1:]]
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}\n{result.stdout}\n{result.stderr}')
        return result

    def obj(self, name, source, target='x86_64-linux-gnu'):
        (self.root / f'{name}.s').write_text(source)
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def symbols(self):
        table = self.run_tool(['readelf', '-sW', 'out']).stdout
        return {match[2]: int(match[1], 16) for match in
                re.finditer(r'(?m)^\s*\d+:\s+([0-9a-f]+)\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$', table)}

    def dump(self, section):
        data, _, sections = self.image()
        row = sections[section]
        return data[row[4]:row[4] + row[5]]

    def image(self):
        data = (self.root / 'out').read_bytes()
        endian = '<' if data[5] == 1 else '>'
        offset = struct.unpack_from(endian + 'Q', data, 40)[0]
        stride, count, names = struct.unpack_from(endian + 'HHH', data, 58)
        rows = [struct.unpack_from(endian + 'IIQQQQIIQQ', data, offset + stride * i)
                for i in range(count)]
        table = rows[names]
        strings = data[table[4]:table[4] + table[5]]
        return data, endian, {strings[row[0]:].split(b'\0')[0].decode(): row for row in rows}

    def assert_thunk(self, address, target):
        data, endian, sections = self.image()
        text = sections['.text']
        words = struct.unpack_from(endian + 'IIII', data, text[4] + address - text[3])
        if words[0] >> 26 == 18:
            delta = (words[0] & 0x3fffffc) - (0x4000000 if words[0] & 0x2000000 else 0)
            self.assertEqual(address + delta, target)
        else:
            self.assertEqual(words[0] & 0xffff0000, 0x3d820000)
            self.assertIn(words[1] & 0xffff0000, (0x398c0000, 0xe98c0000))
            self.assertEqual(words[2:], (0x7d8903a6, 0x4e800420))
            high = struct.unpack('h', struct.pack('H', words[0] & 0xffff))[0]
            low = struct.unpack('h', struct.pack('H', words[1] & 0xffff))[0]
            toc = self.symbols().get('.TOC.', sections['.got'][3] + 0x8000)
            destination = (toc + (high << 16) + low) & ((1 << 64) - 1)
            if words[1] >> 26 == 58:
                table = next(row for row in sections.values()
                             if row[3] <= destination < row[3] + row[5] and row[1] == 1)
                destination = struct.unpack_from(endian + 'Q', data,
                    table[4] + destination - table[3])[0]
            self.assertEqual(destination, target)

    def test_Y6_4_conditional_branches_use_nearby_thunks(self):
        for target, abi in [('powerpc64le-linux-gnu', 2), ('powerpc64-linux-gnu', 2),
                            ('powerpc64-linux-gnu', 1)]:
            for backward in [False, True]:
                for hint in ['', '+', '-']:
                    for padding in [16, 65536]:
                        branch = ('.section .text.start,"ax",@progbits\n.globl _start\n'
                                  f'_start: beq{hint} far\nblr\n')
                        gap = f'.section .text.pad,"ax",@progbits\n.space {padding}\n'
                        far = ('.section .text.far,"ax",@progbits\n.globl far\n'
                               '.type far,@function\nfar: blr\n')
                        obj = self.obj('branch', f'.abiversion {abi}\n' +
                                       (far + gap + branch if backward else branch + gap + far) +
                                       '.section .got,"aw",@progbits\n.quad .TOC.\n', target)
                        for linker in ([reference_lld('ld.lld'), self.root / 'bald', self.root / 'ld.lld']
                                       if abi == 2 else [self.root / 'bald']):
                            self.run_tool([linker, obj, '-o', 'out'])
                            data, endian, sections = self.image()
                            symbols = self.symbols()
                            text = sections['.text']
                            start = symbols['_start']
                            word = struct.unpack_from(endian + 'I', data, text[4] + start - text[3])[0]
                            displacement = (word & 0xfffc) - (0x10000 if word & 0x8000 else 0)
                            destination = start + displacement
                            self.assertEqual(word >> 26, 16)
                            self.assertTrue(-32768 <= displacement < 32768)
                            if padding == 16:
                                self.assertEqual(destination, symbols['far'])
                            else:
                                self.assertNotEqual(destination, symbols['far'])
                                self.assertTrue(text[3] <= destination < text[3] + text[5])
                                self.assert_thunk(destination, symbols['far'])

    def test_Y6_4_thunks_do_not_push_another_branch_out_of_reach(self):
        for target in ['powerpc64le-linux-gnu', 'powerpc64-linux-gnu']:
            obj = self.obj('edge', '.abiversion 2\n.section .text.start,"ax",@progbits\n'
                '.globl _start\n_start: beq near\nbeq far\n'
                '.section .text.mid,"ax",@progbits\n.space 32756\n'
                '.section .text.near,"ax",@progbits\n.globl near\nnear: blr\n'
                '.section .text.pad,"ax",@progbits\n.space 65536\n'
                '.section .text.far,"ax",@progbits\n.globl far\nfar: blr\n'
                '.section .got,"aw",@progbits\n.quad .TOC.\n', target)
            for linker in [reference_lld('ld.lld'), self.root / 'bald', self.root / 'ld.lld']:
                self.run_tool([linker, obj, '-o', 'out'])
                data, endian, sections = self.image()
                symbols = self.symbols()
                text = sections['.text']
                def word(address):
                    return struct.unpack_from(endian + 'I', data, text[4] + address - text[3])[0]
                for offset, symbol in [(0, 'near'), (4, 'far')]:
                    site = symbols['_start'] + offset
                    branch = word(site)
                    delta = (branch & 0xfffc) - (0x10000 if branch & 0x8000 else 0)
                    destination = site + delta
                    if destination != symbols[symbol]:
                        self.assert_thunk(destination, symbols[symbol])

    def test_Y6_9_dtprel_slots_and_dynamic_records(self):
        for target, abi in [('powerpc64le-linux-gnu', 2), ('powerpc64-linux-gnu', 2),
                            ('powerpc64-linux-gnu', 1)]:
            obj = self.obj('dtprel', f'.abiversion {abi}\n.text\n.globl _start\n'
                '_start: addis 3,2,local_tls@got@dtprel@ha\n'
                'ld 3,local_tls@got@dtprel@l(3)\n'
                'ld 4,local_tls@got@dtprel(2)\n'
                'addis 5,2,local_tls@got@dtprel@h\nblr\n'
                '.section .tdata,"awT",@progbits\n.zero 16\n'
                '.globl local_tls\n.hidden local_tls\n.type local_tls,@tls_object\n'
                'local_tls: .quad 7\n', target)
            for linker in ([reference_lld('ld.lld'), self.root / 'bald', self.root / 'ld.lld']
                           if abi == 2 else [self.root / 'bald']):
                for flags in [[], ['-shared']]:
                    self.run_tool([linker, obj, '-o', 'out', *flags])
                    _, endian, _ = self.image()
                    got = self.dump('.got')
                    self.assertIn(struct.pack(endian + 'q', 16 - 0x8000), got)
                    self.assertEqual(len(got), 16)
                    data, _, sections = self.image()
                    text = sections['.text']
                    words = struct.unpack_from(endian + 'IIII', data, text[4])
                    toc = self.symbols().get('.TOC.', struct.unpack_from(endian + 'Q', got)[0])
                    displacement = sections['.got'][3] + 8 - toc
                    self.assertEqual(words[0] & 0xffff, ((displacement + 0x8000) >> 16) & 0xffff)
                    self.assertEqual(words[1] & 0xfffc, displacement & 0xfffc)
                    self.assertEqual(words[2] & 0xfffc, displacement & 0xfffc)
                    self.assertEqual(words[3] & 0xffff, (displacement >> 16) & 0xffff)
            imported = self.obj('imported', f'.abiversion {abi}\n.text\n.globl _start\n'
                '_start: addis 3,2,external_tls@got@dtprel@ha\n'
                'ld 3,external_tls@got@dtprel@l(3)\nblr\n', target)
            for mode in ['bald', 'ld.lld'] if abi == 2 else ['bald']:
                self.run_tool([self.root / mode, '-shared', imported, '-o', 'out'])
                records = self.run_tool(['readelf', '-rW', 'out']).stdout
                self.assertRegex(records, r'R_PPC64_DTPREL64\s+\S+\s+external_tls')

    def test_Y6_9_addended_slots_survive_got_reordering(self):
        obj = self.obj('addended', '.abiversion 2\n.text\n.globl _start\n'
            '_start: addis 3,2,local_tls@got@dtprel@ha+8\n'
            'ld 3,local_tls@got@dtprel@l+8(3)\n'
            'ld 4,local_tls@got@dtprel(2)\nblr\n'
            '.section .tdata,"awT",@progbits\n.zero 16\n'
            '.globl local_tls\n.hidden local_tls\n.type local_tls,@tls_object\n'
            'local_tls: .quad 7,9\n', 'powerpc64le-linux-gnu')
        arguments = [self.root / 'bald', '--incremental', '--stats', '-o', 'out',
                     '--section-start=.got=0x30000', '--section-start=.tdata=0x60000']
        self.env['BALD_CACHE'] = str(self.root / 'reuse.cache')
        for add_reference in [False, True]:
            relocation = '.reloc extra,R_PPC64_GOT_DTPREL16_HA,local_tls+16\n' if add_reference else ''
            extra = self.obj('extra', '.abiversion 2\n.data\n'
                '.globl extra,local_tls\n.type local_tls,@tls_object\nextra: .long 0\n'
                + relocation, 'powerpc64le-linux-gnu')
            self.run_tool([*arguments, extra, obj])
            got = self.dump('.got')
            self.assertIn(struct.pack('<q', 16 - 0x8000), got)
            self.assertIn(struct.pack('<q', 24 - 0x8000), got)
            if add_reference:
                self.assertIn(struct.pack('<q', 32 - 0x8000), got)
        warm = (self.root / 'out').read_bytes()
        self.env['BALD_CACHE'] = 'off'
        self.run_tool([*arguments, extra, obj])
        self.assertEqual(warm, (self.root / 'out').read_bytes())

    def test_Y12_7_documented_gnu_cpp_spellings_in_both_personalities(self):
        obj = self.obj('cpp', '.text\n.globl _Z1f1AI1BIiEE, _Z1fDn\n'
                       '_Z1f1AI1BIiEE: ret\n_Z1fDn: ret\n')
        (self.root / 'v.map').write_text('V { global: extern "C++" { '
                                        '"f(A<B<int> >)"; "f(decltype(nullptr))"; }; local: *; };')
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            if Path(linker).name == 'ld.lld':
                (self.root / 'v.map').write_text('V { global: extern "C++" { "f(A<B<int>>)"; "f(std::nullptr_t)"; }; local: *; };')
            self.run_tool([linker, '-shared', obj, '-o', 'out',
                           '--version-script=v.map', '--no-undefined-version'])
            symbols = self.run_tool(['readelf', '--dyn-syms', '-W', 'out']).stdout
            self.assertIn('_Z1f1AI1BIiEE@@V', symbols)
            self.assertIn('_Z1fDn@@V', symbols)

    def test_Y2_documented_gnu_script_geometry_and_expressions(self):
        obj = self.obj('layout', '.text\n.globl _start\n_start: ret\n'
                       '.section .rodata,"a",@progbits\n.long 7\n'
                       '.data\n.quad 9\n.section .data.rel.ro,"aw",@progbits\n.quad _start\n')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; '
            '.text : { *(.text) } .rodata : { *(.rodata) } '
            '.data : { start = .; *(.data) end = .; size = end - start; '
            'number = 4; origin = SEGMENT_START("text-segment", 0x70000); } '
            '.data.rel.ro : { *(.data.rel.ro) } }')
        expected = None
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', obj, '-T', 's.ld', '-o', 'out'])
            symbols = self.symbols()
            # LLD's scalar assignments are absolute; GNU's remain relative
            # to .data. Each frontend retains its own RELRO policy.
            lld = Path(linker).name == 'ld.lld'
            values = {name: symbols[name] - (0 if lld and name != 'end' else symbols['start'])
                      for name in ['end', 'size', 'number']}
            values['origin'] = symbols['origin']
            if expected is None:
                expected = values
            self.assertEqual(values, expected)
            headers = self.run_tool(['readelf', '-lW', 'out']).stdout
            if lld:
                self.assertIn('GNU_RELRO', headers)
            else:
                self.assertRegex(headers, r'LOAD.*RWE')
                self.assertNotIn('GNU_RELRO', headers)

    def test_Y2_4_documented_script_start_and_segment_start(self):
        obj = self.obj('start', '.text\n.globl _start\n_start: ret\n')
        (self.root / 's.ld').write_text('SECTIONS { .text : { *(.text) } '
                                      'segment = SEGMENT_START("text-segment", 0x70000); }')
        for mode in ['bald', 'ld.lld']:
            self.run_tool([self.root / mode, obj, '-T', 's.ld', '-o', 'out',
                           '--image-base=0x900000'])
            symbols = self.symbols()
            self.assertEqual(symbols['_start'], 0x900000 if mode == 'ld.lld' else 0)
            self.assertEqual(symbols['segment'], 0x70000 if mode == 'ld.lld' else 0x900000)

    def test_Y2_6_documented_sort_union(self):
        obj = self.obj('sort', '.text\n.globl _start\n_start: ret\n'
                       '.section .piece.z,"aw",@progbits\n.byte 2\n'
                       '.section .piece.a,"aw",@progbits\n.byte 1\n')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
            '.sorted : { *(SORT_BY_NAME(.piece.z*) SORT_BY_NAME(.piece.a*)) } }')
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            self.run_tool([linker, obj, '-T', 's.ld', '-o', 'out'])
            self.assertEqual(self.dump('.sorted'), bytes([2, 1]) if Path(linker).name == 'ld.lld' else bytes([1, 2]))

    def test_Y2_7_documented_init_priority(self):
        obj = self.obj('priority', '.text\n.globl _start\n_start: ret\n' + ''.join(
            f'.section {name},"aw",@init_array\n.quad {value}\n' for name, value in [
                ('.init_array', 99), ('.init_array.1', 1),
                ('.init_array.65535', 65535), ('.init_array.0', 0)]))
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
            '.init_array : { *(SORT_BY_INIT_PRIORITY(.init_array*)) } }')
        expected = None
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            self.run_tool([linker, obj, '-T', 's.ld', '-o', 'out'])
            contents = self.dump('.init_array')
            if expected is None:
                expected = contents
            self.assertEqual(contents, struct.pack('<4Q', 0, 1, 65535, 99) if Path(linker).name == 'ld.lld' else expected)

    def test_Y12_2_pic_ifunc_addresses_agree_with_exported_aliases(self):
        require_linux_x86_64(self)
        (self.root / 'library.c').write_text('''
static int implementation(void) { return 41; }
static void *pick(void) { return implementation; }
int local(void) __attribute__((ifunc("pick")));
__asm__(".hidden local");
int public(void) __attribute__((alias("local")));
void *address(void) { return local; }
void *stored = local;
int call(void) { return local(); }
''')
        self.run_tool(['cc', '-fPIC', '-O2', '-c', 'library.c', '-o', 'library.o'])
        (self.root / 'loader.c').write_text('''
#include <dlfcn.h>
int main(int argc, char **argv) {
  void *h = dlopen(argv[1], RTLD_NOW);
  if (!h) return 90;
  void *p = dlsym(h, "public");
  void *(*address)(void) = dlsym(h, "address");
  void **stored = dlsym(h, "stored");
  int (*call)(void) = dlsym(h, "call");
  return !p || !address || !stored || !call || p != address()
      || p != *stored || call() != 41;
}
''')
        self.run_tool(['cc', 'loader.c', '-ldl', '-o', 'loader'])
        # Pinned LLD 23 returns unequal pointers for a hidden alias.
        # Compare each frontend with its corresponding runtime reference.
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            for flags in [[], ['-Bsymbolic'], ['-z', 'pack-relative-relocs']]:
                self.run_tool([linker, '-shared', 'library.o', '-o', 'library.so', *flags])
                result = self.run_tool(['./loader', str(self.root / 'library.so')], success=False)
                self.assertEqual(result.returncode, 1 if Path(linker).name == 'ld.lld' else 0, (linker, flags))
                records = self.run_tool(['readelf', '-rW', 'library.so']).stdout
                self.assertIn('R_X86_64_IRELATIVE', records)
        # Script-assigned IFUNCs have no input symbol at the alias name.
        # Their dynamic symbol must still export the resolver, not the stub.
        scripted = self.obj('scripted', '.text\nimplementation: mov $41,%eax\nret\n'
                            '.globl local\n.type local,@gnu_indirect_function\n'
                            'local: lea implementation(%rip),%rax\nret\n'
                            '.globl address\naddress: mov public@GOTPCREL(%rip),%rax\nret\n'
                            '.globl call\ncall: jmp public@PLT\n'
                            '.data\n.globl stored\nstored: .quad public\n'
                            '.section .note.GNU-stack,"",@progbits\n')
        (self.root / 'alias.ld').write_text('public = local;')
        for linker in ['ld', self.root / 'bald', reference_lld('ld.lld'), self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', '-Bsymbolic', scripted, '-T', 'alias.ld',
                           '-o', 'library.so'])
            result = self.run_tool(['./loader', str(self.root / 'library.so')], success=False)
            # Script aliases follow the same frontend-specific pointer policy
            # as native aliases, while still exporting an IFUNC resolver.
            self.assertEqual(result.returncode, 1 if Path(linker).name == 'ld.lld' else 0, linker)
            symbols = self.run_tool(['readelf', '--dyn-syms', '-W', 'library.so']).stdout
            self.assertRegex(symbols, r'IFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+public\b')


if __name__ == '__main__':
    unittest.main()
