#!/usr/bin/env python3
"""Frozen correctness ordinals 451–500: independent format-level regressions."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf, elf_object
from reference_lld import reference_lld

ELF_BINARY = Path(sys.argv.pop(1)).resolve()
PE_BINARY = Path(sys.argv.pop(1)).resolve()


class Cases(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-open-451-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for format_, binary in [('elf', ELF_BINARY), ('pe', PE_BINARY)]:
            (self.root / format_).mkdir()
            for flavor in ['ld', 'ld.lld']:
                (self.root / format_ / flavor).symlink_to(binary)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, arguments, success=True):
        result = subprocess.run(list(map(str, arguments)), cwd=self.root,
                                env=self.env, capture_output=True, timeout=60)
        if success is not None:
            self.assertEqual(result.returncode == 0, success,
                             f'{arguments}: {result.stderr.decode(errors="replace")}')
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def assemble(self, name, text, triple='x86_64-linux-gnu'):
        source = self.root / (name + '.s')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.run_tool(['clang', '-target', triple, '-c', source, '-o', output])
        return output

    def link(self, format_, objects, flags=(), flavor='ld.lld', reference=False, success=True):
        output = self.root / f'{format_}-{flavor}-{reference}.out'
        tool = reference_lld(flavor) if reference else self.root / format_ / flavor
        self.run_tool([tool, *flags, *objects, '-o', output], success)
        return output

    @staticmethod
    def pe(path):
        data = path.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        optional = pe + 24
        is64 = struct.unpack_from('<H', data, optional)[0] == 0x20b
        directory = optional + (112 if is64 else 96)
        sections = []
        for i in range(struct.unpack_from('<H', data, pe + 6)[0]):
            at = optional + struct.unpack_from('<H', data, pe + 20)[0] + i * 40
            name = data[at:at + 8].split(b'\0', 1)[0]
            size, va, raw_size, raw = struct.unpack_from('<4I', data, at + 8)
            sections.append((name, va, data[raw:raw + min(size, raw_size)]))
        def at_rva(rva):
            for _, address, body in sections:
                if address <= rva < address + len(body):
                    return body[rva - address:]
            raise AssertionError(f'unmapped RVA {rva:x}')
        export_rva = struct.unpack_from('<I', data, directory)[0]
        export_name = b''
        exports = []
        if export_rva:
            name_rva = struct.unpack_from('<I', at_rva(export_rva), 12)[0]
            export_name = at_rva(name_rva).split(b'\0', 1)[0]
            count = struct.unpack_from('<I', at_rva(export_rva), 24)[0]
            names_rva = struct.unpack_from('<I', at_rva(export_rva), 32)[0]
            for i in range(count):
                name_rva = struct.unpack_from('<I', at_rva(names_rva), i * 4)[0]
                exports.append(at_rva(name_rva).split(b'\0', 1)[0])
        return {'entry': struct.unpack_from('<I', data, optional + 16)[0],
                'base': struct.unpack_from('<Q' if is64 else '<I', data, optional + (24 if is64 else 28))[0],
                'subsystem': struct.unpack_from('<H', data, optional + 68)[0],
                'dll_chars': struct.unpack_from('<H', data, optional + 70)[0],
                'chars': struct.unpack_from('<H', data, pe + 22)[0],
                'debug': struct.unpack_from('<II', data, directory + 6 * 8),
                'export_name': export_name, 'exports': exports, 'sections': sections}

    def test_f511_default_versions_match_exact_dynamic_exports(self):
        obj = self.assemble('symver', '.text\n.globl sv_a,sv_b,_start\nsv_a: mov $1,%eax; ret\nsv_b: mov $2,%eax; ret\n.symver sv_a,sv@V0\n.symver sv_b,sv@@V1\n_start: ret\n')
        for pattern in ['sv', 's*']:
            listing = self.root / 'dynamic.list'
            listing.write_text('{ ' + pattern + '; };')
            rows = []
            for reference in [False, True]:
                path = self.link('elf', [obj], ['-pie', '--dynamic-list=' + str(listing)], reference=reference)
                text = self.run_tool(['readelf', '--dyn-syms', '--wide', path]).stdout.decode()
                rows.append([line.split()[-1] for line in text.splitlines() if len(line.split()) >= 8 and line.split()[-1] == 'sv'])
            self.assertEqual(rows, [['sv'], ['sv']])

    def test_f511_versioned_shared_exact_list_remains_preemptible(self):
        obj = self.assemble('sharedver', '.text\n.type f2,@function\n.globl f2,get\n.symver f2,foo@@V2\nf2: mov $2,%eax; ret\nget: call foo@PLT; ret\n.section .note.GNU-stack,"",@progbits\n')
        version = self.root / 'version.map'
        version.write_text('V2 { global: foo; get; local: *; };')
        listing = self.root / 'dynamic.list'
        listing.write_text('{ foo; };')
        source = self.root / 'consumer.c'
        source.write_text('int foo(void){return 8;} extern int get(void); int main(void){return get()!=8;}')
        for flag in ['--dynamic-list=' + str(listing), '--export-dynamic-symbol=foo']:
            for reference in [False, True]:
                path = self.link('elf', [obj], ['-shared', '-Bsymbolic-functions', '--version-script=' + str(version), flag], reference=reference)
                consumer = self.root / 'consumer'
                self.run_tool(['cc', source, path, '-Wl,-E', '-o', consumer])
                result = self.run_tool([consumer], success=None)
                self.assertEqual(result.returncode, 0, (flag, reference))

    def test_f477_donor_bindings_and_input_order(self):
        donor_obj = self.assemble('donor', '.text\n.globl ds\nds: ret\n.data\n.globl varB\nvarB: .quad 1\n.weak weakC\nweakC: .quad 2\n')
        donor = self.root / 'donor.exe'
        self.run_tool(['/usr/bin/ld', '-e', 'ds', '-Ttext=0x500000', donor_obj, '-o', donor])
        borrowed = self.symbols(donor)
        weak = self.assemble('weak', '.data\n.weak varB,weakC\nvarB:.quad 3\nweakC:.quad 4\n')
        strong = self.assemble('strong', '.data\n.globl varB,weakC\nvarB:.quad 3\nweakC:.quad 4\n')
        use = self.assemble('use', '.text\n.globl _start2\n_start2: ret\n.data\n.quad varB,weakC\n')
        for flavor in ['ld', 'ld.lld']:
            for native in [weak, strong]:
                for donor_first in [False, True]:
                    args = ['--just-symbols=' + str(donor), native] if donor_first else [native, '--just-symbols=' + str(donor)]
                    result = []
                    for reference in [False, True]:
                        tool = ('/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')) if reference else self.root / 'elf' / flavor
                        output = self.root / 'donor.out'
                        duplicate = flavor == 'ld.lld' and native == strong
                        self.run_tool([tool, use, *args, '-e', '_start2', '-o', output], success=not duplicate)
                        if not duplicate:
                            symbols = self.symbols(output)
                            result.append([(symbols[name][0] == borrowed[name][0], symbols[name][1] >> 4) for name in [b'varB', b'weakC']])
                    self.assertEqual(*result) if result else None
        archive = self.root / 'definitions.a'
        self.run_tool(['ar', 'rcs', archive, strong])
        for flavor in ['ld', 'ld.lld']:
            for donor_first in [False, True]:
                args = ['--just-symbols=' + str(donor), archive] if donor_first else [archive, '--just-symbols=' + str(donor)]
                result = []
                for reference in [False, True]:
                    tool = ('/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')) if reference else self.root / 'elf' / flavor
                    output = self.root / 'donor-archive.out'
                    self.run_tool([tool, use, *args, '-e', '_start2', '-o', output])
                    result.append(self.symbols(output)[b'varB'][0] == borrowed[b'varB'][0])
                self.assertEqual(*result)
        foreign = self.assemble('foreign-donor', '.globl x\n.set x,0x1234\n', 'powerpc-unknown-linux-gnu')
        reader_foreign = self.assemble('foreign-use', '.text\n.globl _start2\n_start2: ret\n.data\n.quad x\n')
        absolute = self.assemble('absolute-donor', '.globl x\n.set x,0x1234\n')
        for option in [['--just-symbols', absolute], ['--just-symbols=' + str(absolute)], ['-R', absolute], ['-R' + str(absolute)]]:
            for reference in [False, True]:
                tool = '/usr/bin/ld' if reference else self.root / 'elf/ld'
                output = self.root / 'foreign.out'
                self.run_tool([tool, reader_foreign, *option, '-e', '_start2', '-o', output])
                self.assertEqual(self.symbols(output)[b'x'][0], 0x1234)
        output = self.root / 'foreign-donor.out'
        self.run_tool([self.root / 'elf/ld', reader_foreign, '--just-symbols=' + str(foreign), '-e', '_start2', '-o', output])
        self.assertEqual(self.symbols(output)[b'x'][0], 0x1234)
        lone = self.root / 'lone.out'
        self.run_tool([self.root / 'elf/ld', use, '--just-symbols=' + str(donor), '-e', '_start2', '-o', lone])
        self.assertEqual(self.symbols(lone)[b'weakC'][1] >> 4, 2)
        common = self.assemble('common-donor', '.comm donated,32,8\n')
        reader = self.assemble('common-use', '.text\n.globl _start2\n_start2: lea donated(%rip),%rax; ret\n')
        for flavor in ['ld', 'ld.lld']:
            for reference in [False, True]:
                tool = ('/usr/bin/ld' if flavor == 'ld' else reference_lld('ld.lld')) if reference else self.root / 'elf' / flavor
                self.run_tool([tool, reader, '--just-symbols=' + str(common), '-e', '_start2', '-o', lone])
                symbol = self.symbols(lone)[b'donated']
                if flavor == 'ld':
                    self.assertEqual((symbol[0], symbol[2]), (0, 0xfff1))
                else:
                    self.assertEqual(elf(lone)['sections']['.bss'][0][5], 32)
                    self.assertNotEqual(symbol[2], 0xfff1)

    def test_f478_large_commons_allocate_and_merge_through_archives(self):
        source = self.root / 'large.c'
        source.write_text('int big[100]; void _start(void){big[3]=4; long code=big[0]||big[3]!=4; __asm__ volatile("syscall"::"a"(60L),"D"(code):"rcx","r11","memory"); __builtin_unreachable();}')
        obj = self.root / 'large.o'
        self.run_tool(['gcc', '-O1', '-mcmodel=medium', '-fcommon', '-mlarge-data-threshold=8', '-c', source, '-o', obj])
        reference = self.assemble('ref', '.text\n.globl _start\n_start: lea big(%rip),%rax; ret\n')
        data = self.root / 'data.s'
        data.write_text('.largecomm big,400,32\n')
        self.run_tool(['gcc', '-c', data, '-o', self.root / 'data.o'])
        archive = self.root / 'large.a'
        self.run_tool(['ar', 'rcs', archive, self.root / 'data.o'])
        for objects in [[obj], [reference, archive]]:
            for ref in [False, True]:
                tool = '/usr/bin/ld' if ref else self.root / 'elf/ld'
                output = self.root / 'large.out'
                self.run_tool([tool, *objects, '-o', output])
                sections = elf(output)['sections']
                self.assertIn('.lbss', sections, (ref, objects, list(sections)))
                section = sections['.lbss'][0]
                self.assertGreaterEqual(section[5], 400)
                self.assertNotEqual(section[2] & 0x10000000, 0, (ref, objects))
                if objects == [obj]:
                    self.run_tool([output])
        common = self.assemble('common', '.comm big,8,8\n')
        for ref in [False, True]:
            tool = '/usr/bin/ld' if ref else self.root / 'elf/ld'
            output = self.root / 'common.out'
            self.run_tool([tool, reference, common, archive, '-o', output])
            self.assertEqual(elf(output)['sections']['.bss'][0][5], 8)
            self.assertNotIn('.lbss', elf(output)['sections'])
        partial = self.link('elf', [self.root / 'data.o'], ['-r'], flavor='ld')
        self.assertEqual(self.symbols(partial)[b'big'][2], 0xff02)
        preserved = self.root / 'partial.o'
        partial.rename(preserved)
        partial = preserved
        final = self.link('elf', [reference, partial], flavor='ld')
        self.assertGreaterEqual(elf(final)['sections']['.lbss'][0][5], 400)
        for ref in [False, True]:
            output = self.link('elf', [obj], reference=ref)
            self.assertEqual(self.symbols(output)[b'big'][0], 32)
            self.assertEqual(self.symbols(output)[b'big'][2], 0xfff1)

    def test_f485_missing_pe_entry_is_an_error_in_exe_and_dll(self):
        obj = self.assemble('entry', '.text\n.globl other\nother: ret\n', 'x86_64-w64-mingw32')
        for flags in [[], ['--shared'], ['-e', 'missing'], ['--shared', '-e', 'missing']]:
            for reference in [False, True]:
                self.link('pe', [obj], ['-m', 'i386pep', *flags], reference=reference, success=False)

    def test_f486_strip_omits_debug_unless_explicit_build_id(self):
        obj = self.assemble('entry', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n', 'x86_64-w64-mingw32')
        for flags in [[], ['-s'], ['-S'], ['-s', '--build-id=none'], ['-s', '--build-id']]:
            found = []
            for reference in [False, True]:
                output = self.link('pe', [obj], ['-m', 'i386pep', *flags], reference=reference)
                found.append(bool(self.pe(output)['debug'][0]))
            self.assertEqual(found[0], found[1], flags)

    def test_f488_lld_header_switches_and_auto_image_base(self):
        obj = self.assemble('entry', '.text\n.globl mainCRTStartup,DllMainCRTStartup\nmainCRTStartup:\nDllMainCRTStartup: ret\n.data\n.quad mainCRTStartup\n', 'x86_64-w64-mingw32')
        for flags in [['--disable-dynamicbase'], ['--disable-dynamicbase', '--high-entropy-va'],
                      ['--shared'], ['--shared', '--disable-reloc-section'],
                      ['--shared', '--enable-auto-image-base'],
                      ['--shared', '--disable-auto-image-base']]:
            headers = []
            for reference in [False, True]:
                output = self.link('pe', [obj], ['-m', 'i386pep', *flags], reference=reference)
                header = self.pe(output)
                headers.append((header['base'], header['subsystem'], header['dll_chars'], bool(header['chars'] & 1)))
            self.assertEqual(*headers, flags)

    def test_f488_auto_image_base_value_is_unknown_in_lld(self):
        obj = self.assemble('entry', '.text\n.globl DllMainCRTStartup\nDllMainCRTStartup: ret\n', 'x86_64-w64-mingw32')
        for reference in [False, True]:
            self.link('pe', [obj], ['-m', 'i386pep', '--shared', '--enable-auto-image-base=0x40000000'], reference=reference, success=False)

    def test_f490_i386_entry_accepts_one_leading_underscore(self):
        obj = self.assemble('entry', '.text\n.globl _first,_mainCRTStartup\n_first: nop\nret\n_mainCRTStartup: ret\n', 'i686-w64-mingw32')
        for name in ['mainCRTStartup', '_mainCRTStartup']:
            values = []
            for reference in [False, True]:
                output = self.link('pe', [obj], ['-m', 'i386pe', '-e', name], reference=reference)
                values.append(self.pe(output)['entry'] - self.pe(output)['sections'][0][1])
            self.assertEqual(values, [2, 2])

    def test_f491_no_undecorated_to_stdcall_fixup_in_lld(self):
        use = self.assemble('use', '.text\n.globl _mainCRTStartup\n_mainCRTStartup: call _sf\nret\n', 'i686-w64-mingw32')
        definition = self.assemble('definition', '.text\n.globl "_sf@4"\n"_sf@4": ret\n', 'i686-w64-mingw32')
        for reference in [False, True]:
            self.link('pe', [use, definition], ['-m', 'i386pe'], reference=reference, success=False)

    def test_f492_export_directory_names_output_not_library(self):
        obj = self.assemble('entry', '.text\n.globl DllMainCRTStartup,f\nDllMainCRTStartup:\nf: ret\n', 'x86_64-w64-mingw32')
        definition = self.root / 'names.def'
        definition.write_text('LIBRARY other.dll\nEXPORTS\n f\n')
        for reference in [False, True]:
            output = self.link('pe', [obj, definition], ['-m', 'i386pep', '--shared'], reference=reference)
            self.assertEqual(self.pe(output)['export_name'], output.name.encode())

    def test_f493_i386_sections_without_alignment_default_to_sixteen(self):
        objects = []
        for number in [1, 2]:
            obj = self.assemble(f'data{number}', f'.data\n.byte {number}\n', 'i686-w64-mingw32')
            data = bytearray(obj.read_bytes())
            for index in range(struct.unpack_from('<H', data, 2)[0]):
                at = 20 + index * 40
                flags = struct.unpack_from('<I', data, at + 36)[0]
                struct.pack_into('<I', data, at + 36, flags & ~0x00f00000)
            obj.write_bytes(data)
            objects.append(obj)
        entry = self.assemble('entry', '.text\n.globl _mainCRTStartup\n_mainCRTStartup: ret\n', 'i686-w64-mingw32')
        for reference in [False, True]:
            output = self.link('pe', [entry, *objects], ['-m', 'i386pe'], reference=reference)
            body = next(body for name, _, body in self.pe(output)['sections'] if name == b'.data')
            self.assertEqual((body[0], body[16]), (1, 2))

    def test_f494_static_search_finds_unprefixed_lib(self):
        entry = self.assemble('entry', '.text\n.globl mainCRTStartup\nmainCRTStartup: call f\nret\n', 'x86_64-w64-mingw32')
        definition = self.assemble('definition', '.text\n.globl f\nf: ret\n', 'x86_64-w64-mingw32')
        self.run_tool(['llvm-ar', 'rcs', self.root / 'foo.lib', definition])
        for reference in [False, True]:
            self.link('pe', [entry], ['-m', 'i386pep', '-L.', '-Bstatic', '-lfoo'], reference=reference)
        (self.root / 'foo.lib').rename(self.root / 'libfoo.lib')
        for reference in [False, True]:
            self.link('pe', [entry], ['-m', 'i386pep', '-L.', '-lfoo'], reference=reference, success=False)

    def test_f483_nonstring_merge_size_contract(self):
        obj = self.assemble('merge', '.text\n.globl _start\n_start: ret\n.section .rodata.m,"aM",@progbits,4\n.long 1,2\n.byte 9\n')
        for reference in [False, True]:
            self.link('elf', [obj], reference=reference, success=False)
        self.link('elf', [obj], flavor='ld')

    def test_f497_relaxation_never_deletes_past_section_end(self):
        obj = self.assemble('truncated', '.globl _start\n_start: nop\nf: nop\n.reloc ., R_RISCV_CALL_PLT, f\n.reloc ., R_RISCV_RELAX, 0\nauipc ra,0\n', 'riscv64-linux-gnu')
        for flavor in ['ld', 'ld.lld']:
            self.link('elf', [obj], flavor=flavor, success=False)

    def test_f498_extended_low_label_section_pairs(self):
        obj = self.root / 'extended.o'
        text = struct.pack('<III', 0x00000517, 0x00052503, 0x00008067)
        relas = b''.join(struct.pack('<QQq', offset, symbol << 32 | kind, 0)
                         for offset, symbol, kind in [(0, 3, 23), (4, 2, 24)])
        elf_object(obj, [{'name': '.text', 'type': 1, 'flags': 6, 'align': 4, 'data': text},
                         {'name': '.data', 'type': 1, 'flags': 3, 'align': 4, 'data': struct.pack('<I', 42)}],
                   [{'name': '_start', 'section': '.text', 'type': 2},
                    {'name': 'label', 'section': '.text', 'extended': True},
                    {'name': 'value', 'section': '.data'}], machine=243,
                   extra_sections=[{'name': '.rela.text', 'type': 4, 'link': '.symtab', 'info': '.text', 'align': 8, 'entsize': 24, 'data': relas}])
        for reference in [False, True]:
            self.link('elf', [obj], reference=reference)

    def test_f499_bad_dtprel_symbol_is_a_diagnostic(self):
        obj = self.root / 'bad-symbol.o'
        elf_object(obj, [{'name': '.text', 'type': 1, 'flags': 6, 'align': 4, 'data': struct.pack('<I', 0x00008067)},
                         {'name': '.debug_info', 'type': 1, 'data': bytes(8)}],
                   [{'name': '_start', 'section': '.text', 'type': 2}], machine=243,
                   extra_sections=[{'name': '.rela.debug_info', 'type': 4, 'link': '.symtab', 'info': '.debug_info', 'align': 8, 'entsize': 24, 'data': struct.pack('<QQq', 0, 999 << 32 | 9, 0)}])
        for flavor in ['ld', 'ld.lld']:
            self.link('elf', [obj], flavor=flavor, success=False)

    @staticmethod
    def symbols(path):
        image = elf(path)
        sections = image['sections']
        table = sections['.symtab'][0]
        data = image['data']
        shoff = struct.unpack_from('<Q', data, 40)[0]
        strings = struct.unpack_from('<IIQQQQIIQQ', data, shoff + table[6] * 64)
        pool = data[strings[4]:strings[4] + strings[5]]
        result = {}
        for at in range(table[4], table[4] + table[5], 24):
            name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', data, at)
            name = pool[name:].split(b'\0', 1)[0]
            if name:
                result[name] = (value, info, section)
        return result

    def test_f476_lma_resets_after_explicit_load_region(self):
        obj = self.assemble('regions', '.text\n.globl _start\n_start: ret\n.data\n.byte 1\n.section .next,"aw"\n.byte 2\n.bss\n.zero 8\n')
        script = self.root / 'regions.ld'
        script.write_text('MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 0x1000 ram (w!x) : ORIGIN = 0x20000, LENGTH = 0x1000 } SECTIONS { .text : { *(.text) } > rom .data : { *(.data) } > ram AT > rom .next : { *(.next) } > ram .bss : { *(.bss) } > ram }')
        for reference in [False, True]:
            output = self.link('elf', [obj], ['-T', script], reference=reference)
            image = elf(output)
            header = image['sections']['.next'][0]
            load = next(row for row in image['programs'] if row[0] == 1 and row[2] <= header[4] < row[2] + row[5])
            lma = load[4] + header[4] - load[2]
            self.assertEqual(lma, header[3])

    def test_f500_lld_keeps_legacy_arrays_and_pointer_order(self):
        obj = self.assemble('legacy', '.text\n.globl _start\n_start: ret\n.section .ctors.65534,"aw"\n.quad 1,2\n.section .ctors.65533,"aw"\n.quad 3,4\n.section .ctors,"aw"\n.quad 5,6\n.section .dtors.65534,"aw"\n.quad 7,8\n')
        found = []
        for reference in [False, True]:
            output = self.link('elf', [obj], reference=reference)
            sections = elf(output)['sections']
            self.assertNotIn('.init_array', sections)
            found.append((sections['.ctors'][1], sections['.dtors'][1]))
        self.assertEqual(*found)

    def test_f502_gnu_suffixed_default_priority_precedes_bare(self):
        obj = self.assemble('priorities', '.text\n.globl _start\n_start: ret\n.section .init_array,"aw",@init_array\n.quad 13\n.section .init_array.zz,"aw",@init_array\n.quad 34\n')
        output = self.link('elf', [obj], flavor='ld')
        self.assertEqual(elf(output)['sections']['.init_array'][1], struct.pack('<QQ', 34, 13))

    def test_f503_symbol_order_applies_only_to_unsorted_script_specs(self):
        obj = self.assemble('ordered', '.text\n.globl _start\n_start: ret\n.section .text.a,"ax"\n.globl a\na: nop\n.section .text.z,"ax"\n.globl z\nz: nop\n.section .text.m,"ax"\n.globl m\nm: nop\n')
        order = self.root / 'order'
        order.write_text('z\nm\na\n')
        for selector in ['*(.text*)', '*(.text.a) *(.text.z .text.m) *(.text)']:
            script = self.root / 'script.ld'
            script.write_text(f'SECTIONS {{ .text 0x10000 : {{ {selector} }} }}')
            values = []
            for reference in [False, True]:
                output = self.link('elf', [obj], ['-T', script, '--symbol-ordering-file=' + str(order)], reference=reference)
                symbols = self.symbols(output)
                values.append([symbols[name][0] for name in [b'_start', b'a', b'z', b'm']])
            self.assertEqual(*values, selector)

    def test_f506_printed_call_graph_order_includes_locals(self):
        obj = self.assemble('graph', '.section .text.local,"ax"\nlocal: ret\n.section .text.entry,"ax"\n.globl _start\n_start: ret\n.cg_profile local, _start, 3000\n')
        for reference in [False, True]:
            printed = self.root / f'order-{reference}'
            self.link('elf', [obj], ['--call-graph-profile-sort=hfsort', '--print-symbol-order=' + str(printed)], reference=reference)
            self.assertIn(b'local', printed.read_bytes().splitlines())

    def test_f507_symbol_order_preserves_init_fragments_and_priorities(self):
        obj = self.assemble('fixed', '.text\n.globl _start\n_start: ret\n.section .init,"ax"\n.globl pro\npro: nop\n.section .init_array.5,"aw",@init_array\n.globl i5\ni5: .quad 5\n.section .init_array.7,"aw",@init_array\n.globl i7\ni7: .quad 7\n')
        last = self.assemble('last', '.section .init,"ax"\n.globl epi\nepi: ret\n')
        order = self.root / 'fixed-order'
        order.write_text('epi\ni7\n')
        for reference in [False, True]:
            output = self.link('elf', [obj, last], ['--symbol-ordering-file=' + str(order)], reference=reference)
            sections = elf(output)['sections']
            self.assertEqual(sections['.init'][1], bytes([0x90, 0xc3]))
            self.assertEqual(sections['.init_array'][1], struct.pack('<QQ', 5, 7))

    def test_f508_exact_raw_and_cpp_assignments_share_node_order(self):
        obj = self.assemble('versions', '.text\n.globl _Z1fv\n.type _Z1fv,@function\n_Z1fv: ret\n')
        script = self.root / 'versions.map'
        for first in ['global', 'local']:
            script.write_text(f'A {{ {first}: extern "C++" {{ "f()"; }}; }}; B {{ global: _Z1fv; }};')
            for reference in [False, True]:
                output = self.link('elf', [obj], ['-shared', '--version-script=' + str(script)], reference=reference)
                result = self.run_tool(['readelf', '--dyn-syms', '--wide', output]).stdout
                self.assertEqual(b'_Z1fv@@A' in result, first == 'global', result)
                self.assertNotIn(b'_Z1fv@@B', result)

    def test_f501_executable_only_symbols_remain_imports_in_shared_links(self):
        obj = self.assemble('bounds', '.text\n.globl get\nget: ret\n.data\n.quad __executable_start,__dso_handle,__init_array_start,__rela_iplt_start\n')
        output = self.link('elf', [obj], ['-shared'], flavor='ld')
        symbols = self.symbols(output)
        for name in [b'__executable_start', b'__dso_handle', b'__init_array_start', b'__rela_iplt_start']:
            self.assertEqual(symbols[name][2], 0, name)
        pie = self.assemble('pie-bound', '.text\n.globl _start\n_start: ret\n.data\n.quad __rela_iplt_start\n')
        for flavor in ['ld', 'ld.lld']:
            self.link('elf', [pie], ['-pie'], flavor=flavor, success=False)

    def test_f504_gnu_default_assignments_override_input_bounds(self):
        use = self.assemble('use', '.text\n.globl _start\n_start: ret\n.data\n.quad _end,__bss_start,_edata\n.bss\n.zero 64\n')
        definitions = self.assemble('definitions', '.data\n.globl _end,__bss_start,_edata\n_end:\n__bss_start:\n_edata: .quad 0\n')
        output = self.link('elf', [use, definitions], flavor='ld')
        image = elf(output)
        symbols = self.symbols(output)
        bss = image['sections']['.bss'][0]
        data = image['sections']['.data'][0]
        self.assertEqual(symbols[b'_end'][0], bss[3] + bss[5])
        self.assertEqual(symbols[b'__bss_start'][0], bss[3])
        self.assertEqual(symbols[b'_edata'][0], data[3] + data[5])
        self.assertEqual(struct.unpack_from('<QQQ', image['sections']['.data'][1]), tuple(symbols[name][0] for name in [b'_end', b'__bss_start', b'_edata']))

    def test_f505_weak_script_renamed_markers_remain_undefined(self):
        obj = self.assemble('markers', '.text\n.globl _start\n_start: ret\n.section bar,"aw"\n.quad 2\n.data\n.weak __start_bar,__stop_bar\n.quad __start_bar,__stop_bar\n')
        script = self.root / 'marker.ld'
        script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) *(bar) } }')
        for flavor in ['ld', 'ld.lld']:
            output = self.link('elf', [obj], ['-shared', '-T', script], flavor=flavor)
            symbols = self.symbols(output)
            for name in [b'__start_bar', b'__stop_bar']:
                self.assertTrue(name not in symbols or symbols[name][2] == 0, (name, symbols.get(name)))
            self.assertEqual(elf(output)['sections']['.data'][1][:16], bytes(16))

    def test_f510_cpp_function_words_require_quotes(self):
        obj = self.assemble('function', '.text\n.globl _Z1fv\n_Z1fv: ret\n')
        script = self.root / 'unquoted.map'
        for pattern in ['f()', 'f(*)', 'ns::f(int)', 'a<b>', 'a,b']:
            script.write_text(f'V {{ global: extern "C++" {{ {pattern}; }}; local: *; }};')
            for flavor in ['ld', 'ld.lld']:
                self.link('elf', [obj], ['-shared', '--version-script=' + str(script)], flavor=flavor, success=False)

    def test_f487_mingw_lld_has_a_separate_option_table(self):
        obj = self.assemble('entry', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n', 'x86_64-w64-mingw32')
        refused = ['--defsym=x=0', '--disable-large-address-aware', '-M', '--print-map', '--allow-shlib-undefined', '--no-isolation', '--no-bind', '--forceinteg', '--wdmdriver', '--exclude-libs=ALL', '--trace', '--trace-symbol=x', '--Bshareable', '--color-diagnostics=never', '--no-color-diagnostics', '--time-trace', '--add-stdcall-alias', '--plugin-opt=foo']
        for flag in refused:
            for reference in [False, True]:
                self.link('pe', [obj], ['-m', 'i386pep', flag], reference=reference, success=False)
        for flag in ['--no-dynamicbase', '--end-group', '--start-group', '--full-shutdown']:
            for reference in [False, True]:
                self.link('pe', [obj], ['-m', 'i386pep', flag], reference=reference)

    def test_f489_lazy_import_pointer_excludes_auto_export(self):
        obj = self.assemble('library', '.text\n.globl DllMainCRTStartup,foo\nDllMainCRTStartup:\nfoo: ret\n', 'x86_64-w64-mingw32')
        imported = self.assemble('imported', '.data\n.globl __imp_foo\n__imp_foo: .quad 0\n', 'x86_64-w64-mingw32')
        archive = self.root / 'imports.a'
        self.run_tool(['llvm-ar', 'rcs', archive, imported])
        for reference in [False, True]:
            output = self.link('pe', [obj, archive], ['-m', 'i386pep', '--shared', '--export-all-symbols'], reference=reference)
            self.assertNotIn(b'foo', self.pe(output)['exports'])

    def test_f509_canonical_ifunc_agrees_for_direct_got_and_other_modules(self):
        source = self.root / 'ifunc.c'
        source.write_text('static int impl(void){return 42;} static void *res(void){return (void*)impl;} __attribute__((visibility("protected"))) int pifn(void) __attribute__((ifunc("res"))); void *direct_addr(void){return (void*)pifn;}')
        self.run_tool(['clang-18', '-O2', '-fPIC', '-c', source, '-o', self.root / 'ifunc.o'])
        got = self.assemble('got', '.text\n.globl got_addr\n.type got_addr,@function\ngot_addr: mov pifn@GOTPCREL(%rip),%rax\nret\n.section .note.GNU-stack,"",@progbits\n')
        main = self.root / 'consumer.c'
        main.write_text('extern int pifn(void); extern void *direct_addr(void), *got_addr(void); int main(void){return pifn()!=42 || (void*)pifn!=direct_addr() || (void*)pifn!=got_addr();}')
        for reference in [False, True]:
            library = self.link('elf', [self.root / 'ifunc.o', got], ['-shared'], reference=reference)
            library.rename(self.root / 'libifunc.so')
            output = self.root / 'consumer'
            self.run_tool(['clang-18', '-fPIE', '-pie', main, '-L.', '-lifunc', '-Wl,-rpath,' + str(self.root), '-o', output])
            self.assertEqual(self.run_tool([output], success=None).returncode, 0)

    def test_f509_pie_exports_address_taken_ifunc_as_a_function(self):
        library = self.root / 'caller.c'
        library.write_text('int xif(void); void *other_addr(void){return (void*)xif;} int other_call(void){return xif();}')
        self.run_tool(['clang-18', '-shared', '-fPIC', library, '-o', self.root / 'libcaller.so'])
        source = self.root / 'ifunc-main.c'
        source.write_text('static int impl(void){return 42;} static void *res(void){return (void*)impl;} int xif(void) __attribute__((ifunc("res"))); extern void *other_addr(void); extern int other_call(void); int main(void){void *volatile p=(void*)xif;return other_call()!=42 || p!=other_addr() || xif()!=42;}')
        for reference in [False, True]:
            tool = reference_lld('ld.lld') if reference else self.root / 'elf' / 'ld.lld'
            output = self.root / 'ifunc-main'
            self.run_tool(['clang-18', '--ld-path=' + str(tool), '-fPIE', '-pie', source, '-L.', '-lcaller', '-Wl,-rpath,' + str(self.root), '-o', output])
            self.assertEqual(self.run_tool([output], success=None).returncode, 0)


if __name__ == '__main__':
    unittest.main()
