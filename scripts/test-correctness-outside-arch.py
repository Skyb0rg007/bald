#!/usr/bin/env python3
"""Independent F651/F851 sibling qualification, including partial and cached links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--report', type=Path)
args, rest = parser.parse_known_args()
Audit.binary = args.bald.resolve()
sys.argv = [sys.argv[0], *rest]
LINKS = []


def section_flag(path, name, flag, enabled):
    """Change exactly one input section's processor flag, in either ELF byte order."""
    image = elf(path)
    data = bytearray(image['data'])
    order = image['endian']
    wide = image['bits'] == 64
    shoff = struct.unpack_from(order + ('Q' if wide else 'I'), data, 40 if wide else 32)[0]
    width, count = struct.unpack_from(order + 'HH', data, 58 if wide else 46)
    wanted = image['sections'][name][0]
    for index in range(count):
        offset = shoff + index * width
        header = struct.unpack_from(order + ('IIQQQQIIQQ' if wide else '10I'), data, offset)
        if header == wanted:
            flags = header[2] | flag if enabled else header[2] & ~flag
            struct.pack_into(order + ('Q' if wide else 'I'), data, offset + 8, flags)
            path.write_bytes(data)
            return
    raise AssertionError(name)


class OutsideArch(Audit):
    def link(self, flavor, objects, flags=(), output='out', warm=False, reference=False):
        result, image = super().link(flavor, objects, flags, output, warm, reference)
        LINKS.append({'test': self.id(), 'flavor': flavor, 'reference': reference,
                      'flags': list(map(str, flags)), 'warm': warm,
                      'status': result.returncode, 'stderr': result.stderr.decode(errors='replace'),
                      'sha256': hashlib.sha256(image.read_bytes()).hexdigest()
                      if result.returncode == 0 else None})
        self.assertNotIn(b'panicked', result.stderr)
        self.assertNotIn(b'internal error', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        return result, image

    def good(self, flavor, objects, flags=(), reference=False, output='out', warm=False):
        result, image = self.link(flavor, objects, flags, output, warm, reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        return image

    def test_F651_large_flags_or_merge_and_partial_relink(self):
        for mixed in [False, True]:
            first = self.obj('first', '.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.space 8\n'
                             '.section .lfoo,"awl",@progbits\n.quad 2\n'
                             '.section .lbar,"al",@progbits\n.quad 3\n')
            second = self.obj('second', '.section .lfoo,"aw",@progbits\n.quad 4\n'
                              '.section .lbar,"a",@progbits\n.quad 5\n')
            if not mixed:
                section_flag(second, '.lfoo', 0x10000000, True)
                section_flag(second, '.lbar', 0x10000000, True)
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    for partial in [False, True]:
                        with self.subTest(mixed=mixed, flavor=flavor,
                                          reference=reference, partial=partial):
                            objects = [first, second]
                            if partial:
                                objects = [self.good(flavor, objects, ['-r'], reference, 'partial.o')]
                                # GNU -r may keep distinct same-name small/large
                                # records; final links perform their OR merge.
                                if not mixed or flavor == 'ld.lld':
                                    for name in ['.lfoo', '.lbar']:
                                        self.assertTrue(elf(objects[0])['sections'][name][0][2] & 0x10000000)
                            image = elf(self.good(flavor, objects, reference=reference))['sections']
                            for name in ['.lfoo', '.lbar']:
                                self.assertTrue(image[name][0][2] & 0x10000000)
                            if flavor == 'ld.lld':
                                self.assertGreater(image['.lfoo'][0][3], image['.bss'][0][3])
                                self.assertLess(image['.lbar'][0][3], image['.text'][0][3])

    def test_F651_purecode_intersection_endian_and_partial(self):
        targets = [('aarch64-linux-gnu', 'ret'), ('aarch64_be-linux-gnu', 'ret'),
                   ('armv7-linux-gnueabihf', 'bx lr'), ('armebv7-linux-gnueabihf', 'bx lr'),
                   ('thumbv7m-none-eabi', 'bx lr')]
        for target, instruction in targets:
            for mixed in [False, True]:
                first = self.obj('first', '.globl _start\n_start: ' + instruction + '\n', target)
                second = self.obj('second', '.globl other\nother: ' + instruction + '\n', target)
                section_flag(first, '.text', 0x20000000, True)
                section_flag(second, '.text', 0x20000000, not mixed)
                for reference in [True, False]:
                    for partial in [False, True]:
                        with self.subTest(target=target, mixed=mixed,
                                          reference=reference, partial=partial):
                            objects = [first, second]
                            if partial:
                                objects = [self.good('ld.lld', objects, ['-r'], reference, 'partial.o')]
                                self.assertEqual(bool(elf(objects[0])['sections']['.text'][0][2]
                                                      & 0x20000000), not mixed)
                            flags = ['--be8'] if target.startswith('armeb') else []
                            image = elf(self.good('ld.lld', objects, flags, reference=reference))
                            text = image['sections']['.text'][0]
                            self.assertEqual(bool(text[2] & 0x20000000), not mixed)
                            load = next(row for row in image['programs'] if row[0] == 1
                                        and row[3] <= text[3] < row[3] + row[6])
                            self.assertEqual(load[1], 5 if mixed else 1)

    def test_F651_discarded_inputs_do_not_clear_purecode(self):
        for target, instruction in [('aarch64-linux-gnu', 'ret'), ('thumbv7m-none-eabi', 'bx lr')]:
            obj = self.obj('gc', '.section .text.live,"ax"\n.globl _start\n_start: '
                           + instruction + '\n.section .text.dead,"ax"\ndead: ' + instruction + '\n', target)
            section_flag(obj, '.text.live', 0x20000000, True)
            for reference in [True, False]:
                for gc in [False, True]:
                    image = elf(self.good('ld.lld', [obj], ['--gc-sections'] if gc else [], reference))
                    self.assertEqual(bool(image['sections']['.text'][0][2] & 0x20000000), gc)

    def test_F651_scripted_execute_only_segments(self):
        for target, instruction in [('aarch64-linux-gnu', 'ret'), ('thumbv7m-none-eabi', 'bx lr')]:
            obj = self.obj('scripted', '.globl _start\n_start: ' + instruction + '\n', target)
            section_flag(obj, '.text', 0x20000000, True)
            for declaration, expected in [('', 1), ('code PT_LOAD;', 5),
                                           ('code PT_LOAD FLAGS(5);', 5),
                                           ('code PT_LOAD FLAGS(1);', 1)]:
                script = self.root / 'layout.ld'
                script.write_text(('PHDRS { ' + declaration + ' }\n' if declaration else '')
                                  + 'SECTIONS { .text 0x10000 : { *(.text*) }'
                                  + (' :code' if declaration else '') + ' }\n')
                for reference in [True, False]:
                    with self.subTest(target=target, declaration=declaration, reference=reference):
                        image = elf(self.good('ld.lld', [obj], ['-T', script], reference))
                        text = image['sections']['.text'][0]
                        load = next(row for row in image['programs'] if row[0] == 1
                                    and row[3] <= text[3] < row[3] + row[6])
                        self.assertEqual(load[1], expected)

    def riscv(self, target, addend=0):
        name = 'w' + (f'{addend:+d}' if addend else '')
        # Explicit relocations prevent assembler relaxation/fixups from hiding
        # a particular B/J/RVC/CALL form; every field starts with zero displacement.
        source = '.option norelax\n.option rvc\n.weak w\n.globl _start\n_start:\n'
        for i, (reloc, word) in enumerate([
                ('R_RISCV_JAL', '.word 0x000000ef'),
                ('R_RISCV_BRANCH', '.word 0x00b50063'),
                ('R_RISCV_RVC_JUMP', '.2byte 0xa001'),
                ('R_RISCV_RVC_BRANCH', '.2byte 0xc101'),
                ('R_RISCV_CALL', '.word 0x00000097,0x000080e7'),
                ('R_RISCV_CALL_PLT', '.word 0x00000097,0x000080e7')]):
            source += f'site{i}:\n{word}\n.reloc site{i}, {reloc}, {name}\n'
        source += 'ret\n'
        return self.obj('rv', source, target)

    def test_F851_rv32_rv64_all_direct_forms_addends(self):
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            for addend in [0, 2, -2, 6]:
                obj = self.riscv(target, addend)
                for flags in [['-static', '-Ttext=0x80000000'], ['-pie'],
                              ['-static', '--no-relax', '-Ttext=0x400000']]:
                    with self.subTest(target=target, addend=addend, flags=flags):
                        images = [elf(self.good('ld.lld', [obj], flags, reference))
                                  for reference in [True, False]]
                        self.assertEqual(images[0]['sections']['.text'][1],
                                         images[1]['sections']['.text'][1])

    def test_F851_defined_zero_is_not_an_unbound_weak(self):
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            obj = self.riscv(target)
            for reference in [True, False]:
                # Weak definitions at address zero remain real fixed targets.
                result, _ = self.link('ld.lld', [obj], ['-static', '-Ttext=0x80000000', '--defsym=w=0'],
                                      reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'out of', result.stderr)
                # A nearby concrete target must retain its ordinary displacement.
                image = elf(self.good('ld.lld', [obj], ['-static', '-Ttext=0x10000',
                                                       '--defsym=w=_start+8'], reference))
                if reference:
                    expected = image['sections']['.text'][1]
                else:
                    self.assertEqual(image['sections']['.text'][1], expected)

    def test_F851_partial_link_and_cached_weak_definition_transitions(self):
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            obj = self.riscv(target)
            for reference in [True, False]:
                partial = self.good('ld.lld', [obj], ['-r'], reference, 'partial.o')
                direct = elf(self.good('ld.lld', [obj], ['-static', '-Ttext=0x400000'], reference))
                relinked = elf(self.good('ld.lld', [partial], ['-static', '-Ttext=0x400000'], reference))
                self.assertEqual(direct['sections']['.text'][1], relinked['sections']['.text'][1])
            for defined in [False, True, False]:
                obj = self.riscv(target)
                if defined:
                    # Updating the same input path changes weak null to a definition.
                    source = obj.with_suffix('.s').read_text() + '\nw: ret\n'
                    obj = self.obj('rv', source, target)
                warm = self.good('ld.lld', [obj], ['-static', '-Ttext=0x400000'], warm=True)
                fresh = self.good('ld.lld', [obj], ['-static', '-Ttext=0x400000', '--incremental'],
                                  output='fresh/out')
                self.assertEqual(warm.read_bytes(), fresh.read_bytes())

    def test_F851_dynamic_provider_does_not_become_a_self_branch(self):
        for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
            obj = self.obj('caller', '.option norelax\n.weak w\n.type w,@function\n'
                           '.globl _start\n_start: call w\nret\n', target)
            provider = self.obj('provider', '.globl w\n.type w,@function\nw: ret\n', target)
            library = self.good('ld.lld', [provider], ['-shared'], True, 'libprovider.so')
            for reference in [True, False]:
                image = elf(self.good('ld.lld', [obj, library], ['-pie', '--no-relax'], reference))
                text = image['sections']['.text'][1]
                hi, lo = struct.unpack_from('<II', text)
                displacement = (hi & 0xfffff000) + ((lo >> 20) if lo >> 31 == 0 else (lo >> 20) - 4096)
                displacement = (displacement + (1 << 31)) % (1 << 32) - (1 << 31)
                target_address = image['sections']['.text'][0][3] + displacement
                plt = image['sections']['.plt'][0]
                self.assertTrue(plt[3] <= target_address < plt[3] + plt[5],
                                (target, reference, hex(target_address), plt, text.hex()))


if __name__ == '__main__':
    suite = unittest.main(exit=False)
    success = suite.result.wasSuccessful()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({'binary': str(Audit.binary),
            'binary_sha256': hashlib.sha256(Audit.binary.read_bytes()).hexdigest(),
            'reference': reference_lld('ld.lld'), 'methods': suite.result.testsRun,
            'success': success, 'links': LINKS}, indent=2) + '\n')
    raise SystemExit(0 if success else 1)
