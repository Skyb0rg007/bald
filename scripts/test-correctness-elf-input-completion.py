#!/usr/bin/env python3
"""F43/F44/F45/F47 ELF input routes, ownership and bounded relocation fields."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_object

Audit.binary = Path(sys.argv.pop(1)).resolve()


def symbols(path):
    image = elf(path)
    row, data = image['sections']['.symtab']
    strings = image['sections']['.strtab'][1]
    result = {}
    fmt = image['endian'] + ('IBBHQQ' if image['bits'] == 64 else 'IIIBBH')
    size = struct.calcsize(fmt)
    for at in range(0, len(data), size):
        s = struct.unpack_from(fmt, data, at)
        name, info, other, section, value, extent = s if image['bits'] == 64 else (s[0], s[3], s[4], s[5], s[1], s[2])
        label = strings[name:].split(b'\0', 1)[0].decode()
        result[label] = (info, other, section, value, extent)
    return result


class Inputs(Audit):
    def test_f44_side_tables_before_primary_and_cached_archive_edits(self):
        for bits, big, machine, emulation in [(64, False, 62, 'elf_x86_64'), (32, True, 20, 'elf32ppc')]:
            for thin in [False, True]:
                archive = self.root / 'edit.a'
                for value, first in [(1, True), (2, False), (1, True)]:
                    obj = elf_object(self.root / 'edit.o', [
                        {'name': '.data', 'type': 1, 'flags': 3, 'data': bytes([value]) * 8}],
                        [{'name': 'datum', 'section': '.data', 'extended': True, 'size': 8}],
                        bits=bits, big=big, machine=machine, companion_first=first)
                    archive.unlink(missing_ok=True)
                    self.checked(['llvm-ar', 'rcsT' if thin else 'rcs', archive, obj])
                    image, _ = self.compare('ld.lld', [archive], ['-m', emulation, '-u', 'datum'])
                    self.assertEqual(elf(image)['sections']['.data'][1], bytes([value]) * 8)
                    self.assertNotEqual(symbols(image)['datum'][2], 0)

    def test_f44_each_extended_index_table_belongs_to_its_linked_symtab(self):
        for bits, big, machine, emulation in [(64, False, 62, 'elf_x86_64'), (32, False, 3, 'elf_i386'),
                                               (32, True, 20, 'elf32ppc'), (64, True, 22, 'elf64_s390')]:
            endian = '>' if big else '<'
            secondary = bytes(2 * (24 if bits == 64 else 16))
            sections = [{'name': '.data', 'type': 1, 'flags': 3, 'data': b'\xa5\x5a\x37\x13'},
                        {'name': '.alien_shndx', 'type': 18, 'data': struct.pack(endian + 'II', 0, 2),
                         'link': '.secondary', 'align': 4, 'entsize': 4}]
            extra = [{'name': '.secondary', 'type': 2, 'data': secondary, 'link': '.strtab',
                      'info': 1, 'align': bits // 8, 'entsize': 24 if bits == 64 else 16}]
            obj = elf_object(self.root / 'extended.o', sections,
                             [{'name': 'datum', 'section': '.data', 'extended': True, 'size': 4}],
                             bits=bits, big=big, machine=machine, extra_sections=extra)
            for archive in [False, True]:
                inputs = [obj]
                if archive:
                    archive_path = self.root / 'inputs.a'
                    archive_path.unlink(missing_ok=True)
                    self.checked(['llvm-ar', 'rcs', archive_path, obj])
                    inputs = [archive_path]
                flags = ['-m', emulation, '-r', '-u', 'datum']
                reference, ref = self.link('ld.lld', inputs, flags, reference=True, output='reference')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                result, image = self.link('ld.lld', inputs, flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = elf(image)
                definition = symbols(image)['datum']
                self.assertEqual(definition[2], next(i for i, name in enumerate(parsed['sections']) if name == '.data'))
                self.assertEqual(parsed['sections']['.data'][1], b'\xa5\x5a\x37\x13')
                result, second = self.link('ld.lld', [image], flags, output='second')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(elf(second)['sections']['.data'][1], b'\xa5\x5a\x37\x13')

    def test_f44_high_grouped_definition_and_malformed_companion(self):
        for bits, big, machine, emulation in [(64, False, 62, 'elf_x86_64'), (32, True, 20, 'elf32ppc')]:
            endian = '>' if big else '<'
            sections = [{'name': f'.unused{i}', 'type': 1, 'data': b''} for i in range(0xff00)]
            index = len(sections) + 1
            sections += [{'name': '.payload', 'type': 1, 'flags': 0x202, 'data': b'grouped!'},
                         {'name': '.group', 'type': 17, 'data': struct.pack(endian + 'II', 1, index),
                          'link': '.symtab', 'info': 1, 'align': 4, 'entsize': 4}]
            obj = elf_object(self.root / 'high.o', sections,
                             [{'name': 'grouped', 'binding': 2, 'section': '.payload', 'size': 8}],
                             bits=bits, big=big, machine=machine)
            self.checked(['llvm-ar', 'rcs', self.root / 'high.a', obj])
            for inputs in [[obj], [self.root / 'high.a']]:
                for reference in [True, False]:
                    result, output = self.link('ld.lld', inputs, ['-m', emulation, '-r', '-u', 'grouped'],
                                               output='reference' if reference else 'out', reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(elf(output)['sections']['.payload'][1], b'grouped!')
            raw = bytearray(obj.read_bytes())
            shoff = struct.unpack_from(endian + ('Q' if bits == 64 else 'I'), raw, 40 if bits == 64 else 32)[0]
            # The owning companion follows .strtab and .symtab.
            companion = shoff + (len(sections) + 3) * (64 if bits == 64 else 40)
            struct.pack_into(endian + ('Q' if bits == 64 else 'I'), raw,
                             companion + (32 if bits == 64 else 20), 4)
            obj.write_bytes(raw)
            result, _ = self.link('ld.lld', [obj], ['-m', emulation, '-r'])
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b'panicked', result.stderr)

    def test_f45_neutral_data_and_relocation_capability_survive_routes(self):
        for bits, emulation in [(32, 'elf_i386'), (64, 'elf_x86_64')]:
            for kind in [9, 4, 0x40000014]:
                width = (8 if kind == 9 else 12) if bits == 32 else (16 if kind == 9 else 24)
                for populated in [False, True]:
                    payload = bytes(width) if populated else b''
                    if kind == 0x40000014:
                        payload = b'\x08\x01' if populated else b''
                    obj = elf_object(self.root / 'neutral.o', [
                        {'name': '.data', 'type': 1, 'flags': 3, 'data': b'\xa5' * 8},
                        {'name': '.reloc', 'type': kind, 'data': payload, 'link': '.symtab', 'info': '.data',
                         'entsize': width if kind != 0x40000014 else 0, 'align': 1}],
                        [{'name': 'neutral', 'section': '.data', 'size': 8}], bits=bits, machine=0)
                    for archive in [False, True]:
                        inputs = [obj]
                        if archive:
                            path = self.root / 'neutral.a'
                            path.unlink(missing_ok=True)
                            self.checked(['llvm-ar', 'rcs', path, obj])
                            inputs = [path]
                        result, image = self.link('ld.lld', inputs, ['-m', emulation, '-r', '-u', 'neutral'])
                        supported = not (kind == 0x40000014 or bits == 64 and kind == 9)
                        self.assertEqual(result.returncode == 0, not populated and supported, (bits, kind, populated, archive, result.stderr))
                        if populated or not supported:
                            self.assertNotIn(b'panicked', result.stderr)
                        else:
                            self.assertEqual(elf(image)['sections']['.data'][1], b'\xa5' * 8)
                    self.compare('ld.lld', [obj], ['-m', emulation, '-r', '-u', 'neutral'], success=not populated and supported)

    def test_f43_independent_uleb_groups_reservation_edges_and_partial_links(self):
        for bits, emulation in [(32, 'elf32lriscv'), (64, 'elf64lriscv')]:
            for value, width, fits in [(0, 1, True), (127, 1, True), (128, 1, False),
                                        (128, 2, True), (16383, 2, True), (16384, 2, False), (16384, 3, True)]:
                source = '.data\n.globl field\nfield:\n'
                for index, (count, amount) in enumerate([(width, value), (2, 129)]):
                    source += f'p{index}:\n.reloc p{index}, R_RISCV_SET_ULEB128, p{index}+0x100000+{amount}\n'
                    source += f'.reloc p{index}, R_RISCV_SUB_ULEB128, p{index}+0x100000\n'
                    source += '.byte ' + ','.join(['128'] * (count - 1) + ['0']) + '\n.byte 165\n'
                obj = self.obj('uleb', source, f'riscv{bits}-linux-gnu')
                self.compare('ld.lld', [obj], ['-m', emulation], success=fits)
                for reference in [True, False]:
                    result, image = self.link('ld.lld', [obj], ['-m', emulation], reference=reference,
                                              output='reference' if reference else 'out')
                    self.assertEqual(result.returncode == 0, fits, result.stderr)
                    if fits:
                        data = elf(image)['sections']['.data'][1]
                        self.assertEqual(data[width], 165)
                        self.assertEqual(data[width + 3], 165)
                        decoded = sum((b & 127) << (7 * i) for i, b in enumerate(data[:width]))
                        self.assertEqual(decoded, value)
                        previous = obj
                        for stage in range(2):
                            result, previous = self.link('ld.lld', [previous], ['-m', emulation, '-r'],
                                                         output=f'partial{stage}', reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                        result, final = self.link('ld.lld', [previous], ['-m', emulation], output='staged', reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(elf(final)['sections']['.data'][1], data)

    def test_f43_big_endian_uleb_groups_are_byte_oriented(self):
        for bits in [32, 64]:
            data = b'\x80\0\xa5\x80\x80\0\x5a'
            entries = []
            for offset, value in [(0, 129), (3, 16384)]:
                for kind, addend in [(60, 0x100000 + value), (61, 0x100000)]:
                    fields = (offset, (1 << (32 if bits == 64 else 8)) | kind, addend)
                    entries.append(struct.pack('>' + ('QQq' if bits == 64 else 'IIi'), *fields))
            obj = elf_object(self.root / 'big.o', [
                {'name': '.data', 'type': 1, 'flags': 3, 'data': data},
                {'name': '.rela.data', 'type': 4, 'data': b''.join(entries), 'link': '.symtab',
                 'info': '.data', 'align': bits // 8, 'entsize': 24 if bits == 64 else 12}],
                [{'name': 'field', 'section': '.data', 'size': len(data)}], bits=bits, big=True, machine=243)
            flags = ['-m', f'elf{bits}briscv']
            for stage in range(3):
                result, image = self.link('ld.lld', [obj], [*flags, *(['-r'] if stage < 2 else [])], output=f'big{stage}')
                self.assertEqual(result.returncode, 0, result.stderr)
                if stage < 2:
                    obj = image
                else:
                    self.assertEqual(elf(image)['sections']['.data'][1], b'\x81\x01\xa5\x80\x80\x01\x5a')

    def test_f43_malformed_groups_never_consume_a_neighbor(self):
        # The psABI compound group is consecutive SET then SUB at one offset.
        # Missing/reversed partners and unterminated fields are malformed;
        # reference tolerance does not make their output a valid oracle.
        for bits in [32, 64]:
            for operations, field in [([(61, 0)], b'\0'),
                                       ([(60, 128), (61, 0)], b'\0'),
                                       ([(60, 0), (61, 1)], b'\0'),
                                       ([(60, 1), (61, 0)], b'\x80')]:
                entries = [struct.pack('<' + ('QQq' if bits == 64 else 'IIi'),
                                       0, (1 << (32 if bits == 64 else 8)) | kind, addend)
                           for kind, addend in operations]
                obj = elf_object(self.root / 'invalid.o', [
                    {'name': '.data', 'type': 1, 'flags': 3, 'data': field},
                    {'name': '.neighbor', 'type': 1, 'flags': 3, 'data': b'\x5a\xa5'},
                    {'name': '.rela.data', 'type': 4, 'data': b''.join(entries), 'link': '.symtab',
                     'info': '.data', 'align': bits // 8, 'entsize': 24 if bits == 64 else 12}],
                    [{'name': 'field', 'section': '.data'}], bits=bits, machine=243)
                result, _ = self.link('ld.lld', [obj], ['-m', f'elf{bits}lriscv'])
                self.assertNotEqual(result.returncode, 0, (bits, operations, field))
                self.assertNotIn(b'panicked', result.stderr)

    def test_f45_inferred_target_and_demanded_members_share_validation(self):
        for bits, target in [(32, 'i386-linux-gnu'), (64, 'x86_64-linux-gnu')]:
            concrete = self.obj('concrete', '.text\n.globl _start\n_start:ret\n', target)
            for relocated in [False, True, False]:
                sections = [{'name': '.data', 'type': 1, 'flags': 3, 'data': b'neutral!'}]
                if relocated:
                    sections.append({'name': '.rela.data', 'type': 4, 'data': bytes(12 if bits == 32 else 24),
                                     'link': '.symtab', 'info': '.data', 'entsize': 12 if bits == 32 else 24})
                neutral = elf_object(self.root / 'neutral.o', sections,
                                     [{'name': 'neutral', 'section': '.data'}], bits=bits, machine=0)
                for order in [[neutral, concrete], [concrete, neutral]]:
                    self.compare('ld.lld', order, ['-u', 'neutral', '--emit-relocs'], success=not relocated)
                archive = self.root / 'neutral.a'
                archive.unlink(missing_ok=True)
                self.checked(['llvm-ar', 'rcsT', archive, neutral])
                self.compare('ld.lld', [concrete, archive], ['-u', 'neutral', '--emit-relocs'], success=not relocated)


if __name__ == '__main__':
    unittest.main()
