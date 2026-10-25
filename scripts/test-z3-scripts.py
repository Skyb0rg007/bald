#!/usr/bin/env python3
"""Round-three script contracts against GNU ld 2.44 and pinned LLD."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')



class Scripts(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        tmp = tempfile.TemporaryDirectory(prefix='bald-z3-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'ld.lld').symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', BALD_RELINK_CACHE='off')
        self.obj('start', '.text\n.global _start\n_start: mov $60,%eax; mov $23,%edi; syscall\n')

    def run_tool(self, *args):
        p = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, f'{args}\n{p.stderr}')
        return p.stdout

    def obj(self, name, source, flags=()):
        (self.root / (name + '.s')).write_text(source)
        self.run_tool('as', *flags, name + '.s', '-o', name + '.o')
        return name + '.o'

    def link(self, script, *flags, lld=False, reference=False, objects=('start.o',)):
        (self.root / 'script.ld').write_text(script)
        linker = LLD if reference and lld else 'ld' if reference else self.root / 'ld.lld' if lld else BINARY
        self.run_tool(linker, '-T', 'script.ld', *flags, *objects, '-o', 'image')
        return self.root / 'image'

    def sections(self):
        data = (self.root / 'image').read_bytes()
        off = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        rows = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
        strings = rows[names]
        strings = data[strings[4]:strings[4] + strings[5]]
        return [(strings[r[0]:].split(b'\0', 1)[0].decode(), r) for r in rows]

    def section(self, name):
        return next(row for n, row in self.sections() if n == name)

    def symbols(self):
        result = {}
        for line in self.run_tool('readelf', '-sW', 'image').splitlines():
            parts = line.split()
            if len(parts) == 8 and parts[0][:-1].isdigit():
                result[parts[7]] = (int(parts[1], 16), *parts[2:7])
        return result

    def test_lld_sizeof_current_body_tracks_prefix(self):
        self.obj('payload', '.section .payload,"a"\n.byte 0xaa\n')
        names = ['before', 'after_input', 'after_align', 'after_long', 'outside', 'previous']
        for partial in [False, True]:
            for insert in [False, True]:
                prefix = '' if insert else '.text 0x400000 : { *(.text) } '
                address = '' if insert else '0x501003'
                advance = '. += 3;' if insert else '. = ALIGN(16);'
                script = ('SECTIONS { ' + prefix + '.probe ' + address + ' : { '
                          'before = SIZEOF(.probe); *(.payload) '
                          'after_input = SIZEOF(.probe); ' + advance + ' '
                          'after_align = SIZEOF(.probe); LONG(SIZEOF(.probe)); '
                          'after_long = SIZEOF(.probe); previous = SIZEOF(.text); } '
                          'outside = SIZEOF(.probe); }' + (' INSERT AFTER .text;' if insert else ''))
                for lld in [False, True]:
                    with self.subTest(partial=partial, insert=insert, lld=lld):
                        snapshots = []
                        for reference in [True, False]:
                            flags = (['-r'] if partial else []) + (['-Ttext=0x400000'] if insert else [])
                            self.link(script, *flags, lld=lld,
                                      reference=reference, objects=('start.o', 'payload.o'))
                            row = self.section('.probe')
                            data = (self.root / 'image').read_bytes()[row[4]:row[4] + row[5]]
                            syms = self.symbols()
                            # Normalize section-relative GNU values so INSERT's
                            # ordinary image base does not affect this contract.
                            values = [syms[n][0] - (row[3] if syms[n][-1] != 'ABS' else 0)
                                      for n in names]
                            snapshots.append((values, row[5], data))
                        self.assertEqual(snapshots[1], snapshots[0])
                        if lld:
                            values, size, _ = snapshots[1]
                            self.assertEqual(values[:2], [0, 1])
                            self.assertEqual(values[2:5], [size - 4, size, size])

    def test_lld_sizeof_controls_body_growth_and_cached_relinks(self):
        script = ('SECTIONS { .text 0x400000 : { *(.text) } .probe 0x501003 : { '
                  'before = SIZEOF(.probe); *(.payload) '
                  '. += SIZEOF(.probe); doubled = SIZEOF(.probe); '
                  '. = ALIGN(16); aligned = SIZEOF(.probe); } '
                  'outside = SIZEOF(.probe); }')
        names = ['before', 'doubled', 'aligned', 'outside']
        for padding in [0, 3, 0]:
            self.obj('payload', f'.section .payload,"a"\n.byte 0xaa\n.space {padding}\n')
            self.link(script, lld=True, reference=True, objects=('start.o', 'payload.o'))
            expected = [self.symbols()[n][0] for n in names]
            self.assertEqual(expected[:2], [0, 2 * (padding + 1)])
            fresh = None
            for cache in ['0', str(self.root / 'cache'), str(self.root / 'cache')]:
                with self.subTest(padding=padding, cache=cache):
                    self.env['BALD_CACHE'] = cache
                    self.link(script, '--no-fork', '--incremental', lld=True,
                              objects=('start.o', 'payload.o'))
                    self.assertEqual([self.symbols()[n][0] for n in names], expected)
                    actual = (self.root / 'image').read_bytes()
                    if fresh is None:
                        fresh = actual
                    self.assertEqual(actual, fresh)

    def test_lld_sizeof_respects_description_identity_and_empty_backend_sections(self):
        cases = [
            ([False, True], '.probe 0x501003 : { first = SIZEOF(.probe); BYTE(1); } '
             '.probe : { other = SIZEOF(.probe); BYTE(2); last = SIZEOF(.probe); }',
             {'first': 0, 'other': 1, 'last': 1}),
            # LLD leaves forward sizes deferred in -r links; exercise settled
            # section queries here rather than that separate convergence policy.
            ([False], '.probe 0x501003 : { first = SIZEOF(.later); BYTE(1); last = SIZEOF(.later); } '
             '.later : { BYTE(2); BYTE(3); BYTE(4); }', {'first': 3, 'last': 3}),
            # Empty backend sections can report an aligned VMA beyond dot.
            ([False, True], '.got 0x501003 : { first = SIZEOF(.got); last = SIZEOF(.got); }',
             {'first': 0, 'last': 0}),
        ]
        for partials, body, expected in cases:
            script = 'SECTIONS { .text 0x400000 : { *(.text) } ' + body + ' }'
            for partial in partials:
                for reference in [True, False]:
                    with self.subTest(body=body, partial=partial, reference=reference):
                        self.link(script, *(['-r'] if partial else []),
                                  lld=True, reference=reference)
                        syms = self.symbols()
                        self.assertEqual({n: syms[n][0] for n in expected}, expected)
                        self.assertTrue(all(syms[n][-1] == 'ABS' for n in expected))

    def test_Z3_1_preceding_defsym_keeps_input_pattern_index(self):
        script = 'size = DEFINED(size) ? size : 0x80; SECTIONS { .text 0x400000 : { *(.text) } .payload : { *(.extra) } }'
        self.obj('extra', '.section .extra,"a"\n.byte 0x55\n')
        (self.root / 'script.ld').write_text(script)
        for lld in [False, True]:
            self.run_tool(self.root / 'ld.lld' if lld else BINARY, '--defsym=size=0x40',
                          '-T', 'script.ld', 'start.o', 'extra.o', '-o', 'image')
            self.assertEqual(self.section('.payload')[5], 1)
            self.assertNotIn('.extra', [n for n, _ in self.sections()])
            self.assertEqual(self.symbols()['size'][0], 0x40)

    def test_Z3_8_region_alias_of_alias(self):
        script = 'MEMORY { ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 } REGION_ALIAS("first", ram) REGION_ALIAS("second", first) REGION_ALIAS("third", second) SECTIONS { .text : { *(.text) } > third }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            self.assertEqual(self.section('.text')[3], 0x400000)

    def test_F38_redeclare_region_through_long_alias_chain(self):
        for count in [7, 8, 9, 16, 128]:
            aliases = ''.join(f'REGION_ALIAS("a{i}", ' +
                              ('ram' if i == 0 else f'a{i-1}') + ') '
                              for i in range(count))
            declaration = (f'MEMORY {{ a{count-1} (rx) : '
                           'ORIGIN = 0x500000, LENGTH = 0x20000 } ')
            for include in [False, True]:
                (self.root / 'redeclare.ld').write_text(declaration)
                script = ('MEMORY { ram (rw) : ORIGIN = 0x400000, LENGTH = 0x10000 } ' +
                          aliases + ('INCLUDE redeclare.ld ' if include else declaration) +
                          f'SECTIONS {{ .text : {{ *(.text) }} > a{count-1} '
                          '.data : { BYTE(1); } > ram '
                          'origin = ORIGIN(ram); length = LENGTH(ram); '
                          f'alias_origin = ORIGIN(a{count-1}); }}')
                for reference in [True, False]:
                    with self.subTest(count=count, include=include, reference=reference):
                        self.link(script, reference=reference)
                        self.assertEqual(self.section('.text')[3], 0x500000)
                        syms = self.symbols()
                        self.assertEqual(syms['origin'][0], 0x500000)
                        self.assertEqual(syms['alias_origin'][0], 0x500000)
                        self.assertEqual(syms['length'][0], 0x20000)
                        self.assertEqual(subprocess.run([self.root / 'image'],
                                                        timeout=10).returncode, 23)

    def test_F38_invalid_region_alias_declarations(self):
        memory = 'MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 } '
        cases = [
            memory + 'REGION_ALIAS("a", ram) REGION_ALIAS("a", ram)',
            memory + 'REGION_ALIAS("ram", ram)',
            'REGION_ALIAS("a", ram) ' + memory,
            'REGION_ALIAS("a", b) REGION_ALIAS("b", a) ' + memory,
            memory + 'REGION_ALIAS("a", missing)',
        ]
        for lld in [False, True]:
            for text in cases:
                (self.root / 'script.ld').write_text(
                    text + ' SECTIONS { .text 0x400000 : { *(.text) } }')
                for linker in [LLD if lld else 'ld', self.root / 'ld.lld' if lld else BINARY]:
                    with self.subTest(lld=lld, text=text, linker=str(linker)):
                        result = subprocess.run(
                            [str(linker), '-T', 'script.ld', 'start.o', '-o', 'image'],
                            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                        self.assertIn('region', result.stderr.lower())
                        self.assertNotIn('panicked', result.stderr)

    def test_Z3_11_lld_hex_suffix(self):
        script = 'a = 0ah; b = ffh; c = FfH; SECTIONS { .text 400000h : { *(.text) } }'
        for reference in [True, False]:
            self.link(script, lld=True, reference=reference)
            self.assertEqual([self.symbols()[n][0] for n in ['a', 'b', 'c']], [10, 255, 255])
            self.assertEqual(self.section('.text')[3], 0x400000)

    def test_Z3_2_gnu_assignment_metadata_inside_and_outside_sections(self):
        self.obj('alias', '.text\n.globl f\n.hidden f\n.type f,@function\nf: ret\n')
        script = 'a = f; b = f + 1; c = b; SECTIONS { .text 0x1000 : { inner = f; inner_expr = f + 1; *(.text) } }'
        for reference in [True, False]:
            self.link(script, '-shared', reference=reference, objects=('alias.o',))
            syms = self.symbols()
            for name in ['a', 'b', 'c', 'inner', 'inner_expr']:
                self.assertEqual(syms[name][2:4], ('FUNC', 'LOCAL'), name)
                exports = self.run_tool('readelf', '--dyn-syms', '-W', 'image')
                self.assertFalse(any(line.split()[-1:] == [name] for line in exports.splitlines()))

    def test_Z3_3_orphans_keep_their_allocation_and_contents_class(self):
        self.obj('payload', '.section .payload,"a"\n.byte 0x55,0x66\n.section .from,"a"\n.byte 0x77\n')
        self.obj('padding', ''.join(f'.section .padding{i},"a"\n.byte 0\n' for i in range(8200)))
        for padding in [(), ('padding.o',)]:
            for attr in ['NOLOAD', 'INFO']:
                for claim in ['', '*(.from)']:
                    script = f'SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload ({attr}) : {{ BYTE(9); {claim} }} address = ADDR(.payload); /DISCARD/ : {{ *(.padding*) }} }}'
                    for reference in [True, False]:
                        self.link(script, reference=reference, objects=('start.o', 'payload.o', *padding))
                        rows = [r for n, r in self.sections() if n == '.payload']
                        self.assertEqual(len(rows), 2)
                        orphan = next(r for r in rows if r[1] == 1 and r[2] & 2)
                        self.assertEqual(orphan[5], 2)
                        data = (self.root / 'image').read_bytes()
                        self.assertEqual(data[orphan[4]:orphan[4] + 2], bytes([0x55, 0x66]))
                        described = next(r for r in rows if r is not orphan)
                        self.assertEqual(self.symbols()['address'][0], described[3])

    def test_Z3_3_noload_description_does_not_allocate_a_nonalloc_orphan(self):
        self.obj('nonalloc', '.section .payload,""\n.byte 0x55,0x66\n')
        script = 'SECTIONS { .text 0x400000 : { *(.text) } .payload (NOLOAD) : { BYTE(9); } }'
        for reference in [True, False]:
            self.link(script, reference=reference, objects=('start.o', 'nonalloc.o'))
            rows = [r for n, r in self.sections() if n == '.payload']
            self.assertEqual(len(rows), 2)
            orphan = next(r for r in rows if r[2] & 2 == 0)
            self.assertEqual(orphan[1], 1)
            data = (self.root / 'image').read_bytes()
            self.assertEqual(data[orphan[4]:orphan[4] + orphan[5]], bytes([0x55, 0x66]))

    def test_Z3_3_empty_and_input_initialized_descriptions_keep_gnu_classes(self):
        self.obj('from', '.section .from,"a"\n.byte 0x77\n')
        def payload():
            data = (self.root / 'image').read_bytes()
            return [(r[1], r[2] & 2, r[5], b'' if r[1] == 8 else data[r[4]:r[4] + r[5]])
                    for name, r in self.sections() if name == '.payload']
        for flags in ['a', '']:
            self.obj('payload', f'.section .payload,"{flags}"\n.byte 0x55,0x66\n')
            for attr in ['NOLOAD', 'INFO']:
                for claim in [False, True]:
                    pattern = '.from' if claim else '.missing'
                    script = f'SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload ({attr}) : {{ *({pattern}) }} }}'
                    self.link(script, reference=True, objects=('start.o', 'payload.o', 'from.o'))
                    expected = payload()
                    self.link(script, objects=('start.o', 'payload.o', 'from.o'))
                    self.assertEqual(payload(), expected, (flags, attr, claim))

    def lmas(self):
        result = {}
        for line in self.run_tool('objdump', '-h', 'image').splitlines():
            f = line.split()
            if len(f) >= 7 and f[0].isdigit():
                result[f[1]] = tuple(int(v, 16) for v in f[2:5])
        return result

    def phdrs(self):
        data = (self.root / 'image').read_bytes()
        offset = struct.unpack_from('<Q', data, 32)[0]
        size, count = struct.unpack_from('<HH', data, 54)
        return [struct.unpack_from('<IIQQQQQQ', data, offset + i * size) for i in range(count)]

    def test_Z3_4_forward_phdr_inheritance_maps_entry(self):
        script = 'PHDRS { code PT_LOAD; } SECTIONS { . = 0x400000; .text : { *(.text) } .tail : { BYTE(1); } :code }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            addr = self.symbols()['_start'][0]
            self.assertTrue(any(p[0] == 1 and p[3] <= addr < p[3] + p[6] for p in self.phdrs()))
            result = subprocess.run([self.root / 'image'], timeout=5)
            self.assertEqual(result.returncode, 23)

    def test_forward_phdr_inheritance_uses_effective_descriptions(self):
        self.obj('data', '.data\n.quad 1\n')
        cases = [
            ('rejected-rw', '.drop : ONLY_IF_RW { *(.text) } :bad', 1),
            ('rejected-ro', '.drop : ONLY_IF_RO { *(.data) } :bad', 1),
            ('rejected-none', '.drop : ONLY_IF_RW { *(.text) } :NONE', 1),
            ('two-rejected', '.a : ONLY_IF_RW { *(.text) } :bad '
             '.b : ONLY_IF_RO { *(.data) } :NONE', 1),
            # Empty active descriptions still change inheritance. NONE clears
            # it; nonallocated descriptions participate too, as GNU ld does.
            ('empty', '.empty : { *(.absent) } :bad', 0),
            ('nonallocated', '.debug 0 (INFO) : { BYTE(1); } :bad', 0),
            ('none', '.empty : { *(.absent) } :NONE', None),
        ]
        for name, prefix, expected in cases:
            script = ('PHDRS { bad PT_LOAD FLAGS(6); good PT_LOAD FLAGS(5); } '
                      'SECTIONS { . = 0x400000; ' + prefix +
                      ' .text : { *(.text) } '
                      '.data ALIGN(0x1000) : { *(.data) } :good }')
            for reference in [True, False]:
                with self.subTest(case=name, reference=reference):
                    self.link(script, reference=reference, objects=('start.o', 'data.o'))
                    entry = self.symbols()['_start'][0]
                    headers = self.phdrs()
                    owners = [i for i, p in enumerate(headers)
                              if p[0] == 1 and p[3] <= entry < p[3] + p[6]]
                    self.assertEqual(owners, [] if expected is None else [expected])
                    if expected == 1:
                        self.assertTrue(headers[1][1] & 1)
                        result = subprocess.run([self.root / 'image'], timeout=5)
                        self.assertEqual(result.returncode, 23)

    def test_Z3_5_address_align_uses_dot_not_memory_cursor(self):
        script = 'MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 } SECTIONS { . = 0x4000; .text ALIGN(0x100) : { *(.text) } .data : { *(.data) } > ram }'
        self.obj('data', '.data\n.byte 7\n')
        for lld in [False, True]:
            for reference in [True, False]:
                self.link(script, lld=lld, reference=reference, objects=('start.o', 'data.o'))
                self.assertEqual(self.section('.text')[3], 0x4000)
                self.assertEqual(self.section('.data')[3], 0x400c if lld else 0x1000)

    def test_Z3_6_fixed_orphan_follows_script_commands(self):
        script = 'SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } finish = .; }'
        self.obj('data', '.data\n.byte 7\n.section .extra,"ax"\n.byte 9\n')
        for reference in [True, False]:
            self.link(script, '--section-start=.extra=0x500000', reference=reference, objects=('start.o', 'data.o'))
            self.assertEqual(self.section('.extra')[3], 0x500000)
            self.assertEqual(self.section('.data')[3], 0x40000c)
            self.assertEqual(self.symbols()['finish'][0], 0x40000d)

    def test_Z3_7_segment_start_consumes_section_override(self):
        for name in ['text', 'data', 'bss']:
            self.obj('parts', '.text\n.global _start\n_start: ret\n.data\n.byte 7\n.bss\n.space 8\n')
            script = f'a = SEGMENT_START("{name}", 0x2000); SECTIONS {{ . = a; .text : {{ *(.text) }} .data : {{ *(.data) }} .bss : {{ *(.bss) }} }}'
            for lld in [False]:
                for reference in [True, False]:
                    self.link(script, f'-T{name}=0x4000', lld=lld, reference=reference, objects=('parts.o',))
                    self.assertEqual(self.section('.' + name)[3], 0x4000 + {'text': 0, 'data': 1, 'bss': 2}[name])

    def test_Z3_9_explicit_vma_still_aligns_same_region_lma(self):
        script = 'MEMORY { ram (rwx) : ORIGIN = 0x1003, LENGTH = 0x10000 } SECTIONS { .text 0x1200 : ALIGN(0x100) { *(.text) } > ram AT> ram }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            self.assertEqual(self.lmas()['.text'][1:], (0x1200, 0x1100))

    def test_Z3_10_phdr_only_load_excludes_elf_header(self):
        script = 'PHDRS { p PT_LOAD PHDRS; } SECTIONS { .text SIZEOF_HEADERS : { *(.text) } :p }'
        for reference in [True, False]:
            self.link(script, reference=reference)
            p = self.phdrs()[0]
            self.assertEqual(p[2], 64)
            self.assertEqual(p[5], p[6])
            self.assertEqual(p[6], 56 + 12)

    def test_Z3_12_empty_x86_backend_sections_propagate_lma(self):
        for bits in [64, 32]:
            flags = () if bits == 64 else ('--32',)
            self.obj('code', '.text\n.globl _start\n_start: .space 12,0x90\n', flags)
            self.obj('data', '.data\n.byte 7\n.section .tail,"aw"\n.byte 3\n', flags)
            link_flags = () if bits == 64 else ('-melf_i386',)
            for memory in [False, True]:
                for fixed in ['', '0x4000']:
                    prefix = 'MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 }' if memory else ''
                    region = '> ram' if memory else ''
                    script = prefix + f'SECTIONS {{ .text 0x1000 : AT(0x2000) {{ *(.text) }} {region} .data {fixed} : {{ *(.data) }} {region} .tail : {{ *(.tail) }} {region} }}'
                    self.link(script, *link_flags, reference=True, objects=('code.o', 'data.o'))
                    expected = self.lmas()
                    self.run_tool('objcopy', '-O', 'binary', 'image', 'expected.bin')
                    self.link(script, *link_flags, objects=('code.o', 'data.o'))
                    self.assertEqual(self.lmas(), expected, (bits, memory, fixed))
                    self.run_tool('objcopy', '-O', 'binary', 'image', 'actual.bin')
                    self.assertEqual((self.root / 'actual.bin').read_bytes(), (self.root / 'expected.bin').read_bytes())

    def test_empty_got_load_cursor_transitions(self):
        script = ('MEMORY { ram (rwx) : ORIGIN = 0x1000, LENGTH = 0x10000 } '
                  'SECTIONS { .text 0x1000 : { *(.text) } >ram AT>ram '
                  '.data : { *(.data) } >ram AT>ram '
                  '.got : { *(.got) } >ram AT>ram '
                  '.got.plt : { *(.got.plt) } >ram AT>ram '
                  '.tail : { *(.tail) } >ram AT>ram }')
        self.obj('data', '.data\n.globl datum\ndatum: .quad 7\n'
                 '.section .tail,"aw"\n.quad 0x12345678\n')
        self.env['BALD_CACHE'] = str(self.root / 'cursor-cache')
        for used in [False, True, False, True]:
            self.obj('code', '.text\n.globl _start\n_start: ' +
                     ('mov datum@GOTPCREL(%rip),%rax; ret\n' if used else 'ret\n'))
            self.link(script, '--no-relax', reference=True, objects=('code.o', 'data.o'))
            expected = self.lmas()
            self.run_tool('objcopy', '-O', 'binary', 'image', 'expected.bin')
            self.link(script, '--no-relax', objects=('code.o', 'data.o'))
            self.assertEqual(self.lmas(), expected, used)
            self.run_tool('objcopy', '-O', 'binary', 'image', 'actual.bin')
            self.assertEqual((self.root / 'actual.bin').read_bytes(),
                             (self.root / 'expected.bin').read_bytes(), used)


if __name__ == '__main__':
    unittest.main()
