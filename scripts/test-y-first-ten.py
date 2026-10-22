#!/usr/bin/env -S uv run --managed-python --script
"""Executable and object-level regressions for the first unresolved Y findings."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest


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
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out'])
        return (self.root / 'section.bin').read_bytes()

    def test_Y12_7_documented_gnu_cpp_spellings_in_both_personalities(self):
        obj = self.obj('cpp', '.text\n.globl _Z1f1AI1BIiEE, _Z1fDn\n'
                       '_Z1f1AI1BIiEE: ret\n_Z1fDn: ret\n')
        (self.root / 'v.map').write_text('V { global: extern "C++" { '
                                        '"f(A<B<int> >)"; "f(decltype(nullptr))"; }; local: *; };')
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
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
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', obj, '-T', 's.ld', '-o', 'out'])
            symbols = self.symbols()
            values = {name: symbols[name] - symbols['start']
                      for name in ['end', 'size', 'number']}
            values['origin'] = symbols['origin']
            if expected is None:
                expected = values
            self.assertEqual(values, expected)
            headers = self.run_tool(['readelf', '-lW', 'out']).stdout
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
            self.assertEqual(symbols['_start'], 0)
            self.assertEqual(symbols['segment'], 0x900000)

    def test_Y2_6_documented_sort_union(self):
        obj = self.obj('sort', '.text\n.globl _start\n_start: ret\n'
                       '.section .piece.z,"aw",@progbits\n.byte 2\n'
                       '.section .piece.a,"aw",@progbits\n.byte 1\n')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
            '.sorted : { *(SORT_BY_NAME(.piece.z*) SORT_BY_NAME(.piece.a*)) } }')
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
            self.run_tool([linker, obj, '-T', 's.ld', '-o', 'out'])
            self.assertEqual(self.dump('.sorted'), bytes([1, 2]))

    def test_Y2_7_documented_init_priority(self):
        obj = self.obj('priority', '.text\n.globl _start\n_start: ret\n' + ''.join(
            f'.section {name},"aw",@init_array\n.quad {value}\n' for name, value in [
                ('.init_array', 99), ('.init_array.1', 1),
                ('.init_array.65535', 65535), ('.init_array.0', 0)]))
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
            '.init_array : { *(SORT_BY_INIT_PRIORITY(.init_array*)) } }')
        expected = None
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
            self.run_tool([linker, obj, '-T', 's.ld', '-o', 'out'])
            contents = self.dump('.init_array')
            if expected is None:
                expected = contents
            self.assertEqual(contents, expected)

    def test_Y12_2_pic_ifunc_addresses_agree_with_exported_aliases(self):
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
        # Pinned LLD 23 also returns unequal pointers for a hidden alias.
        # GNU supplies the functioning runtime reference for this contract.
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
            for flags in [[], ['-Bsymbolic'], ['-z', 'pack-relative-relocs']]:
                self.run_tool([linker, '-shared', 'library.o', '-o', 'library.so', *flags])
                self.run_tool(['./loader', str(self.root / 'library.so')])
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
        for linker in ['ld', self.root / 'bald', self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', '-Bsymbolic', scripted, '-T', 'alias.ld',
                           '-o', 'library.so'])
            self.run_tool(['./loader', str(self.root / 'library.so')])


if __name__ == '__main__':
    unittest.main()
