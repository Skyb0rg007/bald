#!/usr/bin/env python3
"""PE/COFF regressions, with raw objects and the pinned LLD as oracle.

Usage: python3 scripts/test-pe-coff-symbol-audit.py /path/to/bald-pe
No cross compiler or Windows runtime is required.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('lld-link'))
TEXT = 0x60100020  # code, read/execute, byte aligned
DATA = 0xc0100040
READ = 0x40100040


def u16(data, at):
    return struct.unpack_from('<H', data, at)[0]


def u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


class Image:
    def __init__(self, data):
        pe = u32(data, 60)
        optional = pe + 24
        self.base = (struct.unpack_from('<Q', data, optional + 24)[0]
                     if u16(data, optional) == 0x20b else u32(data, optional + 28))
        self.sections = {}
        self.characteristics = {}
        at = optional + u16(data, pe + 20)
        for i in range(u16(data, pe + 6)):
            header = at + i * 40
            size, rva, raw, offset = struct.unpack_from('<IIII', data, header + 8)
            name = data[header:header + 8].rstrip(b'\0').decode()
            self.sections[name] = (rva, data[offset:offset + min(raw, size)])
            self.characteristics[name] = u32(data, header + 36)

    def address(self, name):
        return self.base + self.sections[name][0]

    def pointer(self):
        return int.from_bytes(self.sections['.rdata'][1][:8], 'little')


class CoffSymbols(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bald-pe-symbol-audit-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        self.entry = self.object('entry', [('.text', b'\xc3', TEXT, [])], [('entry', 0, 1, 2)])

    def object(self, name, sections=(), symbols=(), machine=0x8664):
        data = bytearray(20 + 40 * len(sections))
        struct.pack_into('<HH', data, 0, machine, len(sections))
        strings = bytearray(4)

        def string_offset(text):
            offset = len(strings)
            strings.extend(text.encode() + b'\0')
            return offset

        for i, (section, body, chars, relocations) in enumerate(sections):
            at = 20 + i * 40
            encoded = (section.encode() if len(section) <= 8
                       else f'/{string_offset(section)}'.encode())
            data[at:at + 8] = encoded.ljust(8, b'\0')
            struct.pack_into('<II', data, at + 16, len(body), len(data))
            data.extend(body)
            struct.pack_into('<I', data, at + 24, len(data))
            struct.pack_into('<H', data, at + 32, len(relocations))
            struct.pack_into('<I', data, at + 36, chars)
            for relocation in relocations:
                data.extend(struct.pack('<IIH', *relocation))
        table = len(data)
        for symbol in symbols:
            text, value, section, kind, *auxiliary = symbol
            aux = auxiliary[0] if auxiliary else b''
            encoded = (text.encode().ljust(8, b'\0') if len(text) <= 8
                       else struct.pack('<II', 0, string_offset(text)))
            data.extend(encoded + struct.pack('<IhHBB', value, section, 0, kind, len(aux) // 18) + aux)
        struct.pack_into('<II', data, 8, table, (len(data) - table) // 18)
        struct.pack_into('<I', strings, 0, len(strings))
        data.extend(strings)
        path = self.directory / (name + '.obj')
        path.write_bytes(data)
        return path

    def link(self, inputs, flags=(), reference=False, success=True, cache=False):
        binary = LLD if reference else BINARY
        output = self.directory / ('lld.exe' if reference else 'bald.exe')
        # These tests inspect cache edits synchronously and then remove their
        # directory. A detached writer can publish a stamp during cleanup.
        command = [binary, *([] if reference else ['--no-fork']),
                   '/entry:entry', '/subsystem:console', '/nodefaultlib',
                   '/safeseh:no', '/opt:noref', '/out:' + str(output), *flags, *map(str, inputs)]
        result = subprocess.run(command, env=dict(self.env, BALD_CACHE=str(output) + '.cache') if cache else self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return Image(output.read_bytes())
        self.assertNotEqual(result.returncode, 0, str(command))
        self.assertNotIn('panicked', result.stderr)
        return result

    def reference(self, name, machine=0x8664, addend=0, kind=1, width=8):
        return self.object('reference', [('.rdata', addend.to_bytes(width, 'little'), READ,
                                        [(0, 0, kind)])], [(name, 0, 0, 2)], machine)

    def weak(self, filename, fallback, value=0, section=-1, body=b'', comdat=False):
        aux = struct.pack('<II', 2, 3) + bytes(10)
        sections = [('.data', body, DATA, [])] if section > 0 else []
        symbols = [('value', 0, 0, 105, aux), (fallback, value, section, 3)]
        if comdat:
            sections = [('.text', body, TEXT | 0x1000, [])]
            section_aux = bytearray(18)
            section_aux[14] = 2
            aux = struct.pack('<II', 4, 3) + bytes(10)
            symbols = [('value', 0, 0, 105, aux), ('.text', 0, 1, 3, section_aux),
                       (fallback, value, section, 3)]
        return self.object(filename, sections, symbols)

    def test_mingw_comdat_size_rules(self):
        for selections in [(2, 3), (3, 2), (3, 3)]:
            for lengths in [(1, 2), (2, 2)]:
                inputs = [self.entry]
                for i, (selection, size, length) in enumerate(zip(selections, [1, 2], lengths)):
                    aux = bytearray(18)
                    struct.pack_into('<I', aux, 0, length)
                    aux[14] = selection
                    inputs.append(self.object(str(i), [('.text', b'\xc3' * size, TEXT | 0x1000, [])],
                                              [('.text', 0, 1, 3, aux), ('value', 0, 1, 2)]))
                with self.subTest(selections=selections, lengths=lengths):
                    for reference in [False, True]:
                        self.link(inputs, ['-lldmingw'], reference, success=lengths[0] == lengths[1])

    def test_weak_search_precedence_matrix(self):
        ref = self.reference('value')
        for first in range(1, 5):
            for second in range(1, 5):
                for storage in [2, 3]:
                    inputs = [self.entry, ref]
                    for i, search in enumerate([first, second]):
                        aux = struct.pack('<II', 2, search) + bytes(10)
                        inputs.append(self.object(f'weak{i}', symbols=[
                            ('value', 0, 0, 105, aux), (f'fallback{i}', 111 * (i + 1), -1, storage)]))
                    success = first == 4 or second == 4
                    with self.subTest(first=first, second=second, storage=storage):
                        for reference in [False, True]:
                            result = self.link(inputs, reference=reference, success=success)
                            if success:
                                self.assertEqual(result.pointer(), 222 if first == 4 and second != 4 else 111)

    def test_incremental_weak_search_kind_change(self):
        ref = self.reference('value')
        for first, second, expected in [(4, 3, 222), (3, 4, 111), (4, 4, 111), (4, 3, 222)]:
            inputs = [self.entry, ref]
            for i, search in enumerate([first, second]):
                aux = struct.pack('<II', 2, search) + bytes(10)
                inputs.append(self.object(f'weak{i}', symbols=[
                    ('value', 0, 0, 105, aux), (f'fallback{i}', 111 * (i + 1), -1, 3)]))
            self.assertEqual(self.link(inputs, ['/incremental'], cache=True).pointer(), expected)

    def test_icf_preserves_maximum_alignment(self):
        for alignments in [(1, 64), (64, 1), (4, 8), (8, 4)]:
            objects = [self.entry]
            for i, alignment in enumerate(alignments):
                aux = bytearray(18)
                struct.pack_into('<I', aux, 0, 2)
                struct.pack_into('<H', aux, 12, 1)
                aux[14] = 2
                chars = (TEXT & ~0xf00000) | (alignment.bit_length() << 20) | 0x1000
                objects.append(self.object(f'icf{i}', [('.text$fold', b'\x90\xc3', chars, [])],
                                           [('.text', 0, 1, 3, aux), (f'fold{i}', 0, 1, 2)]))
            refs = self.object('icf-refs', [('.rdata', bytes(16), READ, [(0, 0, 1), (8, 1, 1)])],
                               [('fold0', 0, 0, 2), ('fold1', 0, 0, 2)])
            for reference in [False, True]:
                image = self.link([*objects, refs], ['/opt:icf'], reference=reference)
                first, second = struct.unpack('<QQ', image.sections['.rdata'][1][:16])
                self.assertEqual(first, second, (alignments, reference))
                self.assertEqual(first % max(alignments), 0)
                image = self.link([*objects, refs], ['/opt:noicf'], reference=reference)
                first, second = struct.unpack('<QQ', image.sections['.rdata'][1][:16])
                self.assertNotEqual(first, second)

    def test_empty_output_section_has_no_address(self):
        for storage in [2, 3]:
            empty = self.object('empty', [('.empty', b'', DATA, [])], [('value', 0, 1, storage)])
            # Local references must use the defining object's symbol index.
            local = self.object('local', [('.empty', b'', DATA, []),
                                        ('.rdata', bytes(8), READ, [(0, 0, 1)])], [('value', 0, 1, storage)])
            for reference in [False, True]:
                self.link([self.entry, empty], reference=reference)
                self.link([self.entry, local], reference=reference, success=False)
                if storage == 2:
                    self.link([self.entry, empty, self.reference('value')], reference=reference, success=False)
                    # A zero-sized contribution in a nonempty output section
                    # can still mark a boundary, including the end of storage.
                    data = self.object('data', [('.empty', b'payload', DATA, [])])
                    for inputs, offset in [([empty, data], 0), ([data, empty], 7)]:
                        image = self.link([self.entry, *inputs, self.reference('value')], reference=reference)
                        self.assertEqual(image.pointer(), image.address('.empty') + offset)

    def test_section_class_symbol_uses_group_start_after_merge(self):
        for spelling in ['.mysect', '.mysect$other']:
            ref = self.object('section-ref', [('.rdata', bytes(8), READ, [(0, 0, 1)])],
                              [(spelling, DATA, 0, 104)])
            grouped = self.object('grouped', [('.mysect$z', b'zzz', DATA, []),
                                             ('.mysect$a', b'aaa', DATA, [])])
            data = self.object('data', [('.data', b'12345678', DATA, [])])
            for reference in [False, True]:
                for flags in [[], ['/merge:.mysect=.data']]:
                    image = self.link([self.entry, ref, data, grouped], flags, reference=reference)
                    target, offset = ('.data', 8) if flags else ('.mysect', 0)
                    self.assertEqual(image.pointer(), image.address(target) + offset)
                    self.assertEqual(image.sections[target][1][offset:offset+6], b'aaazzz')
        # An ordinary external with the same spelling stays undefined.
        self.link([self.entry, self.reference('.mysect$other'), grouped], success=False)

    def test_local_in_losing_comdat_targets_selected_section(self):
        for large_first in [False, True]:
            for icf in [False, True]:
                aux = bytearray(18)
                aux[14] = 6  # LARGEST
                struct.pack_into('<I', aux, 0, 2)
                small = self.object('small', [('.text$code', b'\xc3\x90', TEXT | 0x1000, []),
                                              ('.rdata', bytes(8), READ, [(0, 3, 1)])],
                                    [('.text$code', 0, 1, 3, aux), ('leader', 0, 1, 2),
                                     ('local', 0, 1, 3)])
                struct.pack_into('<I', aux, 0, 4)
                large = self.object('large', [('.text$code', b'\xc3\x90\x90\x90', TEXT | 0x1000, [])],
                                    [('.text$code', 0, 1, 3, aux), ('leader', 0, 1, 2)])
                # Separate reference section: verify both pointers in one image.
                ref = self.object('leader-ref', [('.data', bytes(8), DATA, [(0, 0, 1)])],
                                  [('leader', 0, 0, 2)])
                inputs = [self.entry, *( [large, small] if large_first else [small, large]), ref]
                for reference in [False, True]:
                    # A displaced earlier winner retains its local identity;
                    # a copy that lost when read has no local contribution.
                    if large_first:
                        self.link(inputs, ['/opt:ref,icf' if icf else '/opt:ref,noicf'],
                                  reference=reference, success=False)
                        continue
                    image = self.link(inputs, ['/opt:ref,icf' if icf else '/opt:ref,noicf'], reference=reference)
                    leader = int.from_bytes(image.sections['.data'][1][:8], 'little')
                    self.assertNotEqual(image.pointer(), leader, (large_first, icf))
                    # The local pointer addresses the earlier contribution,
                    # while the global reference binds the final winner.
                    at = image.pointer() - image.address('.text')
                    self.assertGreaterEqual(at, 0)
                    self.assertEqual(image.sections['.text'][1][at:at+1], b'\xc3')

    def test_shadowed_absolute_values_do_not_conflict(self):
        strong = self.object('strong', [('.data', bytes(8), DATA, [])], [('value', 0, 1, 2)])
        absolute = [self.object(f'abs{i}', symbols=[('value', value, -1, 2)])
                    for i, value in enumerate([42, 43])]
        ref = self.reference('value')
        for reference in [False, True]:
            image = self.link([self.entry, strong, *absolute, ref], reference=reference)
            self.assertEqual(image.pointer(), image.address('.data'))
            self.link([self.entry, *absolute, strong, ref], reference=reference, success=False)
            for symbols, success in [([('value', 0, 1, 2), ('value', 42, -1, 2),
                                       ('value', 43, -1, 2)], True),
                                     ([('value', 42, -1, 2), ('value', 43, -1, 2),
                                       ('value', 0, 1, 2)], False)]:
                combined = self.object('combined', [('.data', bytes(8), DATA, [])], symbols)
                self.link([self.entry, combined, ref], reference=reference, success=success)

    def test_image_base_user_definition_wins(self):
        strong = self.object('strong', [('.data', bytes(8), DATA, [])], [('__ImageBase', 0, 1, 2)])
        ref = self.reference('__ImageBase')
        for reference in [False, True]:
            image = self.link([self.entry, strong, ref], reference=reference)
            self.assertEqual(image.pointer(), image.address('.data'))
        # Changed references must also obey precedence during incremental emission.
        for addend in [0, 8]:
            ref = self.reference('__ImageBase', addend=addend)
            image = self.link([self.entry, strong, ref], ['/incremental'], cache=True)
            self.assertEqual(image.pointer(), image.address('.data') + addend)

    def test_msvc_constructor_symbols_keep_input_definitions(self):
        for name in ['__CTOR_LIST__', '__DTOR_LIST__']:
            strong = self.object('strong', [('.data', bytes(8), DATA, [])], [(name, 0, 1, 2)])
            ref = self.reference(name)
            for reference in [False, True]:
                image = self.link([self.entry, strong, ref], reference=reference)
                self.assertEqual(image.pointer(), image.address('.data'))

    def test_section_layout_at_file_and_cache_dependency(self):
        layout = self.directory / 'layout.txt'
        data = self.object('data', [('.data', bytes(8), DATA, [])])
        for names in ['.data\n.text\n', '.text\n.data\n']:
            layout.write_text(names)
            for reference in [False, True]:
                image = self.link([self.entry, data], ['/sectionlayout:@' + str(layout)],
                                  reference=reference, cache=True)
                self.assertEqual(list(image.sections)[0], names.splitlines()[0])

    def test_absolute_definition_suppresses_duplicate_weak_diagnostics(self):
        strong = self.object('strong', symbols=[('value', 42, -1, 2)])
        inputs = [self.entry, strong, self.weak('weak1', 'first'),
                  self.weak('weak2', 'second', 1), self.reference('value')]
        for reference in [False, True]:
            self.assertEqual(self.link(inputs, reference=reference).pointer(), 42)
            combined = self.object('combined', symbols=[
                ('value', 0, 0, 105, struct.pack('<II', 4, 3) + bytes(10)),
                ('value', 0, 0, 105, struct.pack('<II', 5, 3) + bytes(10)),
                ('first', 0, -1, 3), ('second', 1, -1, 3), ('value', 42, -1, 2)])
            self.assertEqual(self.link([self.entry, combined, self.reference('value')],
                                       reference=reference).pointer(), 42)

    def test_object_local_fallback_identity_is_not_its_name(self):
        for section in [-1, 1]:
            inputs = [self.entry, self.weak('weak1', 'local', 0, section, b'A'),
                      self.weak('weak2', 'local', 1 if section < 0 else 0, section, b'B')]
            for reference in [False, True]:
                result = self.link(inputs, reference=reference, success=False)
                self.assertIn('duplicate symbol', result.stderr)

    def test_real_weak_definition_replaces_optional_zero(self):
        for comdat in [False, True]:
            for flags in [['/lld-allow-duplicate-weak'], ['-lldmingw']]:
                zero = self.weak('zero', 'fallback0')
                real = self.weak('real', 'fallback1', 0, 1, b'\xc3', comdat)
                inputs = [self.entry, self.reference('value'), zero, real]
                for reference in [False, True]:
                    image = self.link(inputs, [*flags, '/opt:ref'], reference=reference)
                    name = '.text' if comdat else '.data'
                    # The selected local COMDAT follows entry in .text.
                    self.assertEqual(image.pointer(), image.address(name) + int(comdat))
                if comdat:
                    # GC plans must notice an absolute fallback changing from
                    # nonzero to zero, making the other COMDAT reachable.
                    self.weak('zero', 'fallback0', 1)
                    image = self.link(inputs, [*flags, '/opt:ref'], cache=True)
                    self.assertEqual(image.pointer(), 1)
                    self.weak('zero', 'fallback0', 0)
                    image = self.link(inputs, [*flags, '/opt:ref'], cache=True)
                    self.assertEqual(image.pointer(), image.address('.text') + 1)

        # Many replacements stay linear, including local slots becoming
        # external definitions. Both phases must use the selected identity.
        count = 256
        for old_class in [2, 3]:
            for new_class in [2, 3]:
                optional, real, refs = [], [], []
                for i in range(count):
                    aux = struct.pack('<II', 3 * i + 2, 3) + bytes(10)
                    optional.extend([(f'weak{i}', 0, 0, 105, aux),
                                     (f'zero{i}', 0, -1, old_class)])
                    real.extend([(f'weak{i}', 0, 0, 105, aux),
                                 (f'real{i}', i * 8, 1, new_class)])
                    refs.append((f'weak{i}', 0, 0, 2))
                zero = self.object('zeros', symbols=optional)
                strong = self.object('real', [('.data', bytes(count * 8), DATA, [])], real)
                ref = self.object('references', [('.rdata', bytes(count * 8), READ,
                                  [(i * 8, i, 1) for i in range(count)])], refs)
                for reference in [False, True]:
                    image = self.link([self.entry, zero, strong, ref],
                                      ['/lld-allow-duplicate-weak', '/opt:ref'], reference=reference)
                    values = struct.unpack('<' + 'Q' * count, image.sections['.rdata'][1])
                    self.assertEqual(values, tuple(image.address('.data') + i * 8 for i in range(count)))

    def test_custom_debug_prefix_is_loaded_data(self):
        data = self.object('debug', [('.debugme', b'payload', READ, [])])
        for reference in [False, True]:
            image = self.link([self.entry, data], reference=reference)
            self.assertIn('.debugme', image.sections)
            self.assertEqual(image.sections['.debugme'][1], b'payload')

    def test_debug_names_flags_and_malformed_relocation_matrix(self):
        names = ['.debug', '.debugme', '.debug$S', '.debug$T', '.debug_info',
                 '.debug_line', '.debug_infoX', '.debug$SX', '.zdebug_info', '.rdebug']
        for name in names:
            for chars in [READ, DATA, READ | 0x2000000]:
                for malformed in [False, True]:
                    for options in [[], ['/opt:ref'], ['/merge:.debugme=.rdata']]:
                        with self.subTest(name=name, chars=chars, malformed=malformed, options=options):
                            obj = self.object('debugmatrix', [(name, b'\x04\0\0\0payload!', chars,
                                               [(0, 0, 0xffff)] if malformed else [])], [('entry', 0, 0, 2)])
                            results = []
                            errors = []
                            for binary in [LLD, BINARY]:
                                out = self.directory / 'matrix.exe'
                                result = subprocess.run([binary, '/entry:entry', '/subsystem:console',
                                    '/nodefaultlib', '/opt:noref', '/out:' + str(out), *options,
                                    str(self.entry), str(obj)], env=self.env, capture_output=True, timeout=30)
                                self.assertNotIn(b'panicked', result.stderr)
                                errors.append(result.stderr)
                                if result.returncode:
                                    results.append((False, None))
                                else:
                                    image = Image(out.read_bytes())
                                    results.append((True, sorted((n, b) for n, (_, b) in image.sections.items() if n != '.edata')))
                            self.assertEqual(results[0], results[1], errors)

    def test_debug_name_flag_and_strip_edits_match_fresh(self):
        for name, chars, debug in [('.debugme', READ, 'none'), ('.debug', READ, 'none'),
                ('.debug_info', READ, 'none'), ('.debug_info', READ | 0x2000000, 'dwarf'),
                ('.debugme', DATA, 'dwarf'), ('.debugme', DATA, 'none')]:
            obj = self.object('editdebug', [(name, bytes(16), chars, [])])
            options = ['/incremental', '/debug:' + debug, '/merge:.debugme=.data']
            def payload(image):
                # Incremental images reserve tails; compare live bytes and permissions.
                return sorted((n,b[:1 if n == '.text' else 16], image.characteristics[n] & 0xe2000000) for n,(_,b) in image.sections.items() if b and n in ['.text','.data','.debugme','.debug'])
            cached = self.link([self.entry,obj],options,cache=True)
            fresh = self.link([self.entry,obj],options)
            reference = self.link([self.entry,obj],options,reference=True)
            self.assertEqual(payload(cached),payload(fresh))
            self.assertEqual(payload(fresh),payload(reference))

    def test_machine_neutral_object_without_symbol_table(self):
        neutral = self.object('neutral', [('.data', b'neutral', DATA, [])], machine=0)
        data = bytearray(neutral.read_bytes())
        # A COFF object without symbols can omit the symbol/string tables.
        table = u32(data, 8)
        struct.pack_into('<II', data, 8, 0, 0)
        neutral.write_bytes(data[:table])
        arm = self.object('arm', [('.data', b'arm', DATA, [])], machine=0xaa64)
        for reference in [False, True]:
            for inputs in [[self.entry, neutral], [neutral, self.entry]]:
                for flags in [[], ['/machine:x64']]:
                    image = self.link(inputs, flags, reference=reference)
                    self.assertEqual(image.sections['.data'][1], b'neutral')
                self.link([*inputs, arm], reference=reference, success=False)

    def test_unsigned_address_addends(self):
        for machine, kind, name, code in [(0x8664, 2, 'entry', b'\xc3'),
                                         (0xaa64, 1, 'entry', bytes.fromhex('c0035fd6')),
                                         (0x14c, 6, '_entry', b'\xc3')]:
            entry = self.object('entry', [('.text', code, TEXT, [])], [(name, 0, 1, 2)], machine)
            for addend in [0x80000000, 0xffff0000, 0xffffffff]:
                ref = self.reference(name, machine, addend, kind, 4)
                for reference in [False, True]:
                    image = self.link([entry, ref], ['/base:0x10000'], reference=reference)
                    self.assertEqual(image.pointer(), (image.address('.text') + addend) & 0xffffffff)

    def test_f31_nonzero_leaders_and_selected_extent(self):
        for local in (0, 1, 3, 4, 5):
            for reverse in (False, True):
                aux = bytearray(18)
                aux[14] = 6
                struct.pack_into('<I', aux, 0, 4)
                small = self.object('small-offset', [('.text$c', b'ABCD', TEXT | 0x1000, []),
                    ('.rdata', bytes(8), READ, [(0, 3, 1)])],
                    [('.text$c', 0, 1, 3, aux), ('leader', 2, 1, 2), ('inside', local, 1, 3)])
                struct.pack_into('<I', aux, 0, 6)
                large = self.object('large-offset', [('.text$c', b'uvwxyz', TEXT | 0x1000, [])],
                                    [('.text$c', 0, 1, 3, aux), ('leader', 1, 1, 2)])
                inputs = [self.entry, *([large, small] if reverse else [small, large])]
                if reverse:
                    for reference in [False, True]:
                        self.link(inputs, reference=reference, success=False)
                else:
                    image = self.link(inputs)
                    oracle = self.link(inputs, reference=True)
                    at = image.pointer() - image.address('.text')
                    expected = oracle.pointer() - oracle.address('.text')
                    self.assertEqual(at, expected)
                    self.assertEqual(image.sections['.text'][1][at:at+1], oracle.sections['.text'][1][expected:expected+1])
                # Change selected storage to a smaller winner: interior offset
                # at its end cannot borrow padding from another contribution.
                aux[14] = 2
                struct.pack_into('<I', aux, 0, 2)
                winner = self.object('first-winner', [('.text$c', b'XY', TEXT | 0x1000, [])],
                                    [('.text$c', 0, 1, 3, aux), ('leader', 1, 1, 2)])
                # ANY selection must agree in both copies.
                # Rebuild rather than mutate auxiliary bytes by guessed offsets.
                loser = self.object('loser-offset', [('.text$c', b'abcdef', TEXT | 0x1000, []),
                    ('.rdata', bytes(8), READ, [(0, 3, 1)])],
                    [('.text$c', 0, 1, 3, aux), ('leader', 2, 1, 2), ('inside', local, 1, 3)])
                for reference in [False, True]:
                    self.link([self.entry, winner, loser], reference=reference, success=False)


    def test_f31_associative_loser_is_not_redirected_by_section_number(self):
        leader = bytearray(18)
        leader[14] = 2
        child = bytearray(18)
        child[14] = 5
        struct.pack_into('<H',child,12,1)
        for target, addend in ((3,1),(5,0)):
            inputs = []
            for name, body, reference in [('winner',b'WINNER',False),('loser',b'padLOSER',True)]:
                sections = [('.text$c',b'\xc3',TEXT|0x1000,[]),
                            ('.data$c',body,DATA|0x1000,[])]
                if reference:
                    sections.append(('.rdata',addend.to_bytes(8,'little'),READ,[(0,target,1)]))
                inputs.append(self.object(name,sections,[('.text$c',0,1,3,leader),('owner',0,1,2),
                    ('.data$c',0,2,3,child),('inside',1,2,3,bytes(18))]))
            # The loser has the same section number, but is a different owner.
            # Deliberately reject instead of inventing a child redirection.
            self.link([self.entry,*inputs],success=False)
            image = self.link([self.entry,*inputs[::-1]])
            at = image.pointer()-image.address('.data')
            self.assertEqual(image.sections['.data'][1][at:at+2],b'ad')



if __name__ == '__main__':
    unittest.main()
