#!/usr/bin/env python3
"""Regression coverage for correctness round 7, F1334--F1343."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def test_f1334_absolute_exact_library_stays_under_search_directory(self):
        entry = self.obj('entry', '.globl _start\n_start: call foo\n')
        a = self.obj('a', '.globl foo\nfoo: mov $3,%eax; ret\n')
        b = self.obj('b', '.globl foo\nfoo: mov $5,%eax; ret\n')
        archive = self.root / 'x.a'
        self.checked(['ar', 'rc', archive, a])
        nested = self.root / ('sub' + str(archive))
        nested.parent.mkdir(parents=True)
        self.checked(['ar', 'rc', nested, b])
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [entry, '-Lsub', '-l:' + str(archive)])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'\xb8\x05\x00\x00\x00\xc3', Elf(image).section_bytes(Elf(image).sections['.text']))
        nested.unlink()
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, [entry, '-Lsub', '-l:' + str(archive)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'cannot find', result.stderr)

    def test_f1335_g_selects_shared_unless_followed_by_a_number(self):
        entry = self.obj('entry', '.globl _start\n_start: ret\n')
        other = self.obj('other', '.globl extra\nextra: ret\n')
        for tail, shared, extra in [(['-G', other], True, True),
                                    (['-G'], True, False),
                                    (['-G', '--build-id=none'], True, False),
                                    (['-G', '8', other], False, True),
                                    (['-G', '0x10', other], False, True),
                                    (['-G', '010', other], False, True)]:
            with self.subTest(tail=tail):
                result, image = self.link('bald', [entry, *tail])
                self.assertEqual(result.returncode, 0, result.stderr)
                e = Elf(image)
                self.assertEqual(int.from_bytes(e.data[16:18], 'little'), 3 if shared else 2)
                self.assertEqual('extra' in e.symbols(), extra)
        result, _ = self.link('bald', [entry, '-r', '-G'])
        self.assertNotEqual(result.returncode, 0)

    def test_f1336_llvm_response_keeps_vertical_whitespace(self):
        entry = self.obj('entry', '.globl _start\n_start: ret\n')
        for separator in ['\x0b', '\x0c']:
            name = 'left' + separator + 'right.o'
            (self.root / name).write_bytes(entry.read_bytes())
            for contents in [name, '"left"' + separator + 'right.o']:
                response = self.root / 'args.rsp'
                response.write_text(contents)
                result, _ = self.link('ld.lld', ['@' + str(response)])
                self.assertEqual(result.returncode, 0, result.stderr)
                result, _ = self.link('bald', ['@' + str(response)])
                self.assertNotEqual(result.returncode, 0)

    def test_f1337_gdb_index_skips_dead_dwarf5_ranges(self):
        (self.root / 'dead.c').write_text('int dead1(int x){return x*7;}\nint dead2(int x){return x*9;}\n')
        (self.root / 'live.c').write_text('__attribute__((noinline)) int live(int x){return x+1;}\nint main(int c,char**v){return live(c);}\n')
        for compiler in ['gcc', 'clang']:
            for name in ['dead', 'live']:
                self.checked([compiler, '-g', '-gdwarf-5', '-ggnu-pubnames', '-O1',
                              '-ffunction-sections', '-c', name + '.c', '-o', name + '.o'])
            for dead in ['0xffffffffffffffff', '0xfffffffffffffffe']:
                table = '.debug_addr' if compiler == 'clang' else '.debug_rnglists'
                self.checked([compiler, '-B' + str(self.root), '-fuse-ld=lld', 'dead.o', 'live.o',
                              '-Wl,--threads=1,--gdb-index,--gc-sections',
                              '-Wl,-z,dead-reloc-in-nonalloc=' + table + '=' + dead, '-o', 'program'])
                self.assertGreater(Elf(self.root / 'program').sections['.gdb_index'][5], 0)

    def test_f1338_gnu_build_id_separators(self):
        entry = self.obj('entry', '.globl _start\n_start: ret\n')
        for style, expected in [('0x01-23:45ab', '012345ab'),
                                ('0x-01--23:', '0123'),
                                ('0x0123-4567-89ab-cdef', '0123456789abcdef')]:
            result, image = self.link('bald', [entry], ['--fatal-warnings', '--build-id=' + style])
            self.assertEqual(result.returncode, 0, result.stderr)
            e = Elf(image)
            note = e.section_bytes(e.sections['.note.gnu.build-id'])
            self.assertEqual(note[16:16 + int.from_bytes(note[4:8], 'little')], bytes.fromhex(expected))
            result, _ = self.link('ld.lld', [entry], ['--build-id=' + style])
            self.assertNotEqual(result.returncode, 0)
        for invalid in ['0x0-1', '0x01:2', '0x:', '0x01-zz']:
            result, image = self.link('bald', [entry], ['--build-id=' + invalid])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('.note.gnu.build-id', Elf(image).sections)
            self.assertIn(b'unrecognized --build-id', result.stderr)

    def test_f1339_archive_merge_scans_keep_original_input_indices(self):
        entry = self.obj('entry', '.globl _start\n_start: call a; call b; ret\n')
        members = []
        for name, count in [('a', 3), ('b', 97)]:
            members.append(self.obj(name, '.text\n.globl ' + name + '\n' + name + ': ret\n'
                                    '.section .rodata.str1.1,"aMS",@progbits,1\n'
                                    + '.asciz "' + name * count + '"\n.section .unused,""\n.zero 4096\n'))
        filler = self.obj('filler', '.section .unused,""\n.zero 9437184\n')
        archive = self.root / 'large.a'
        self.checked(['ar', 'rc', archive, *members, filler])
        dso_obj = self.obj('dso', '.globl external\nexternal: ret\n')
        dso = self.root / 'libexternal.so'
        self.checked(['ld', '-shared', dso_obj, '-o', dso])
        tail = self.obj('tail', '.weak tailweak\ntailweak: ret\n.section .tm_clone_table,"aw"\n')
        flags = ['-pie', '--unresolved-symbols=ignore-all']
        result, image = self.link('bald', [entry, archive, dso, tail], flags)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = Elf(image).section_bytes(Elf(image).sections['.rodata'])
        self.assertIn(b'aaa\0', expected)
        self.assertIn(b'b' * 97 + b'\0', expected)
        for objects in [[entry, *members, dso, tail], [entry, archive, dso, tail]]:
            result, image = self.link('bald', objects, flags, warm=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Elf(image).section_bytes(Elf(image).sections['.rodata']), expected)

    def test_f1339_static_libstdcpp_program_links_and_runs(self):
        (self.root / 'ld').symlink_to(self.binary)
        source = self.root / 'big.cc'
        source.write_text('''#include <regex>
#include <future>
#include <sstream>
#include <variant>
#include <iostream>
int main(){std::regex r("a+"); std::string s="aaa";
auto f=std::async(std::launch::async,[]{return 7;});
std::stringstream ss; ss<<f.get(); std::variant<int,std::string> v=s;
std::cout<<std::regex_match(s,r)<<ss.str()<<std::get<std::string>(v)<<"\\n";}
''')
        self.checked(['g++', '-c', source, '-o', 'big.o'])
        for flags in [[], ['-no-pie'], ['-Wl,--gc-sections']]:
            self.checked(['g++', '-B' + str(self.root), '-static-libstdc++', 'big.o',
                          '-Wl,--threads=4', *flags, '-o', 'program'])
            self.assertEqual(self.checked([self.root / 'program']), b'17aaa\n')

    def test_f1340_gnu_insert_dot_places_the_following_section(self):
        obj = self.obj('insert', '.globl _start\n.text\n_start: ret\n'
                       '.section .rodata,"a"\n.quad 1,2\n.section .foo,"a"\n.long 1\n'
                       '.section .bar,"aw"\n.long 2\n')
        for body, names in [('. = ALIGN(0x1000); __mystart = .; .myins : { *(.foo) } __myend = .;', ['.myins']),
                            ('.a1 : { *(.foo) } . = ALIGN(0x100); .a2 : { *(.bar) }', ['.a1', '.a2']),
                            ('. = . + 0x37; .myins : { *(.foo) }', ['.myins'])]:
            script = self.root / 'insert.ld'
            script.write_text('SECTIONS { ' + body + ' } INSERT AFTER .rodata;')
            self.checked(['ld', '-T', script, obj, '-o', 'reference'])
            expected = Elf(self.root / 'reference')
            for warm in [False, True, True]:
                result, image = self.link('bald', [obj], ['-T', script], warm=warm)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual = Elf(image)
                for name in names:
                    self.assertEqual(actual.sections[name][3], expected.sections[name][3])
                if '__mystart' in actual.symbols():
                    self.assertEqual(actual.symbols()['__mystart'][0], actual.sections['.myins'][3])
                    self.assertEqual(actual.symbols()['__myend'][0], actual.sections['.myins'][3] + 4)


    def test_f1341_gnu_insert_preserves_default_bss_word_padding(self):
        for target, emulation, word in [('x86_64-linux-gnu', 'elf_x86_64', 8),
                                        ('i386-linux-gnu', 'elf_i386', 4)]:
            obj = self.obj('bss', '.globl _start\n.text\n_start: ret\n'
                           '.section .foo,"a"\n.byte 1\n.bss\n.byte 0\n', target)
            script = self.root / 'bss.ld'
            for leading in ['', '. = ALIGN(0x100);']:
                script.write_text('SECTIONS { ' + leading + ' .myins : { *(.foo) } } INSERT AFTER .text;')
                for warm in [False, True, True]:
                    result, image = self.link('bald', [obj], ['-m', emulation, '-T', script], warm=warm)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    e = Elf(image)
                    bss = e.sections['.bss']
                    self.assertEqual(bss[5], word)
                    self.assertEqual(e.symbols()['_end'][0], bss[3] + word)
                    self.assertEqual(e.symbols()['_end'][0] % word, 0)
            script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .foo : { *(.foo) } .bss : { *(.bss) } }')
            result, image = self.link('bald', [obj], ['-m', emulation, '-T', script])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Elf(image).sections['.bss'][5], 1)

    def test_f1342_lld_nonallocated_sections_restore_the_location_counter(self):
        for input_flags in ['a', '']:
            obj = self.obj('nonalloc', '.globl _start\n.text\n_start: ret\n'
                           '.section .rodata,"a"\n.quad 1,2\n.section .foo,"' + input_flags + '"\n.long 1\n.data\n.quad 3\n')
            for kind in ['INFO', 'COPY', 'OVERLAY']:
                script = self.root / 'nonalloc.ld'
                script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
                                  '.info (' + kind + ') : { *(.foo) } '
                                  '.rodata : { *(.rodata) } .data : { *(.data) } }')
                for flavor, reference in [('ld.lld', 'ld.lld'), ('bald', 'ld')]:
                    self.checked([reference, '-T', script, obj, '-o', 'reference'])
                    expected = Elf(self.root / 'reference')
                    for warm in [False, True, True]:
                        result, image = self.link(flavor, [obj], ['-T', script], warm=warm)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        actual = Elf(image)
                        for name in ['.text', '.info', '.rodata', '.data']:
                            address = expected.sections[name][3]
                            # Incremental links reserve spare code bytes, advancing dot.
                            if warm and name != '.text' and address:
                                address += actual.sections['.text'][5] - expected.sections['.text'][5]
                            self.assertEqual(actual.sections[name][3], address,
                                             (input_flags, kind, flavor, warm, name))
                        self.assertEqual(actual.sections['.info'][2] & 2, 0)

    def test_f1343_gnu_unpaged_sections_honor_explicit_starts(self):
        obj = self.obj('unpaged', '.globl _start\n.text\n_start: ret\n'
                       '.section .foo,"a"\n.long 1\n.data\nd: .quad 1\n.bss\nb: .zero 8\n')
        for magic in ['-n', '-N']:
            for placement in [['-Tdata=0x800000'], ['-Tbss=0x900000'],
                              ['--section-start=.foo=0x300000'],
                              ['-Ttext=0x500000', '-Tdata=0x800000', '-Tbss=0x900000']]:
                flags = [magic, *placement]
                self.checked(['ld', *flags, obj, '-o', 'reference'])
                expected = Elf(self.root / 'reference')
                result, image = self.link('bald', [obj], flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual = Elf(image)
                for name in ['.text', '.foo', '.data', '.bss']:
                    # GNU and Bald use different default bases under -N.
                    if any(flag.startswith(('--section-start=' + name + '=', '-T' + name[1:] + '='))
                           for flag in placement):
                        self.assertEqual(actual.sections[name][3], expected.sections[name][3],
                                         (flags, name))
                self.assertTrue(all(p[7] == 1 for p in actual.segments if p[0] == 1))


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
