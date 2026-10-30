#!/usr/bin/env python3
"""GNU per-input dynamic relocation ownership, tags, and REL addends (F1512)."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols

Audit.binary = Path(sys.argv.pop(1)).resolve()


def dynamic(parsed):
    data = parsed['sections']['.dynamic'][1]
    fmt = parsed['endian'] + ('qQ' if parsed['bits'] == 64 else 'iI')
    return dict(struct.iter_unpack(fmt, data))


def records(parsed, name):
    row, data = parsed['sections'][name]
    wide = parsed['bits'] == 64
    fmt = parsed['endian'] + ('QQ' if wide else 'II') + ('q' if wide else 'i') * (row[1] == 4)
    result = []
    for record in struct.iter_unpack(fmt, data):
        address, info = record[:2]
        if row[1] == 4:
            addend = record[2]
        else:
            addend = next(struct.unpack_from(parsed['endian'] + 'I', contents, address - target[3])[0]
                          for target, contents in parsed['sections'].values()
                          if target[1] != 8 and target[2] & 2 and target[3] <= address < target[3] + target[5])
        result.append((address, info & (0xffffffff if wide else 0xff), addend))
    return result


class DynamicRelocationInputs(Audit):
    def fixture(self, bits=64, symbolic=False, unaligned=False):
        word = '.quad' if bits == 64 else '.long'
        obj = self.obj('dynamic', '.text\n.globl _start\n_start: ret\n.section .rt,"aw",@progbits\n'
                       + ('.byte 7\n' if unaligned else '')
                       + ('.hidden _start\n' if symbolic else '') + f'{word} ' + ('external' if symbolic else '_start')
                       + f'\n{word} tab+3\n.data\n.p2align 3\ntab: {word} _start+5\n',
                       target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
        return obj

    def script(self, claim='*(.rel*.rt)', tail='', before=False):
        script = self.root/'dynamic.ld'
        owned = '.rt_rel : { __rt_rel_start = .; ' + claim + ' __rt_rel_stop = .; } '
        pool = '.rela.dyn : { *(.rela.data) } ' if before else '.rela.dyn : { *(.rela*) } .rel.dyn : { *(.rel*) } '
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rt : { *(.rt) } '
                          '.data : { *(.data*) } ' + (pool + owned if before else owned + pool) + tail + ' }')
        return script

    def images(self, objects, script, bits=64, extra=(), flavor='bald', warm=False):
        flags = ['-pie', '--no-dynamic-linker', '-z', 'notext', '-T', script, *extra]
        if bits == 32:
            flags += ['-m', 'elf_i386']
        for reference in (True, False):
            result, image = self.link(flavor, objects, flags, reference=reference, output='ref' if reference else 'out')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            yield elf(image)
        if warm:
            for _ in range(2):
                self.compare(flavor, objects, flags)

    def test_rel_and_rela_records_tags_addends_and_warm_links(self):
        for bits in (64, 32):
            with self.subTest(bits=bits):
                obj = self.fixture(bits)
                script = self.script()
                stride = 24 if bits == 64 else 8
                for parsed in self.images([obj], script, bits, warm=True):
                    symbols = elf_symbols(parsed)
                    self.assertEqual(symbols['__rt_rel_stop'][0] - symbols['__rt_rel_start'][0], stride*2)
                    row = parsed['sections']['.rt_rel'][0]
                    self.assertEqual(row[1], 4 if bits == 64 else 9)
                    rt = parsed['sections']['.rt'][0][3]
                    self.assertEqual(records(parsed, '.rt_rel'), [(rt, 8, symbols['_start'][0]),
                                                                 (rt+bits//8, 8, symbols['tab'][0]+3)])
                    pool = '.rela.dyn' if bits == 64 else '.rel.dyn'
                    self.assertEqual(records(parsed, pool), [(symbols['tab'][0], 8, symbols['_start'][0]+5)])
                    tags = dynamic(parsed)
                    self.assertEqual(tags[7 if bits == 64 else 17], row[3])
                    self.assertEqual(tags[8 if bits == 64 else 18], stride*3)
                    self.assertEqual(tags.get(0x6ffffff9 if bits == 64 else 0x6ffffffa, 0), 1)

    def test_file_qualified_claims_and_input_order(self):
        first = self.fixture()
        second = self.obj('second', '.section .rt,"aw",@progbits\n.quad _start+9\n')
        script = self.script('*dynamic.o(.rel*.rt)')
        for inputs in ([first, second], [second, first]):
            for parsed in self.images(inputs, script):
                symbols = elf_symbols(parsed)
                # BFD's dynamic inputs belong to its first object's internal file.
                expected = 3 if inputs[0] == first else 0
                self.assertEqual(len(records(parsed, '.rt_rel')) if '.rt_rel' in parsed['sections'] else 0, expected)
                self.assertEqual(len(records(parsed, '.rela.dyn')), 4-expected)

    def test_all_claimed_and_discarded_inputs(self):
        obj = self.fixture()
        script = self.script('*(.rel*.rt .rel*.data)')
        for parsed in self.images([obj], script):
            self.assertEqual(len(records(parsed, '.rt_rel')), 3)
            self.assertEqual(dynamic(parsed)[8], 72)
            self.assertEqual(dynamic(parsed).get(0x6ffffff9, 0), 0)
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rt : { *(.rt) } '
                          '.data : { *(.data*) } /DISCARD/ : { *(.rela.rt) } .rela.dyn : { *(.rela*) } }')
        for parsed in self.images([obj], script):
            symbols = elf_symbols(parsed)
            self.assertEqual(records(parsed, '.rela.dyn'), [(symbols['tab'][0], 8, symbols['_start'][0]+5)])
            self.assertEqual(dynamic(parsed)[8], 24)

    def test_symbolic_claim_keeps_default_pool_relative_prefix(self):
        obj = self.fixture(symbolic=True)
        script = self.script(before=True)
        for parsed in self.images([obj], script, extra=['-shared']):
            self.assertEqual(sorted(r[1] for r in records(parsed, '.rt_rel')), [1, 8])
            self.assertEqual(dynamic(parsed).get(0x6ffffff9), 1)
            self.assertEqual(dynamic(parsed)[8], 72)

    def test_relr_leaves_unaligned_owned_records_unpacked(self):
        obj = self.fixture(unaligned=True)
        script = self.script()
        for parsed in self.images([obj], script, extra=['-z', 'pack-relative-relocs']):
            self.assertEqual(len(records(parsed, '.rt_rel')), 2)
            self.assertEqual(dynamic(parsed)[8], 48)
            self.assertGreater(dynamic(parsed).get(35, 0), 0)

    def test_claim_survives_discarded_pool_and_coalesced_output(self):
        obj = self.fixture()
        for body, count in [('.rt_rel : { *(.rela.rt) } /DISCARD/ : { *(.rela*) }', 2),
                            ('.rt_rel : { *(.rela.rt) *(.rela*) }', 3)]:
            script = self.root/'other.ld'
            script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rt : { *(.rt) } '
                              '.data : { *(.data*) } '+body+' }')
            for parsed in self.images([obj], script):
                self.assertEqual(len(records(parsed, '.rt_rel')), count)
                self.assertEqual(dynamic(parsed)[8], count*24)
                self.assertEqual(dynamic(parsed)[7], parsed['sections']['.rt_rel'][0][3])

    def test_noload_claim_matches_gnu_failure(self):
        obj = self.fixture()
        script = self.script()
        script.write_text(script.read_text().replace('.rt_rel :', '.rt_rel (NOLOAD) :'))
        for reference in (True, False):
            result, _ = self.link('bald', [obj], ['-pie', '-T', script], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'no contents', result.stderr)

    def test_cross_architecture_records_and_endianness(self):
        for target, bits, instruction, relative in [
            ('aarch64-linux-gnu', 64, 'ret', 1027),
            ('aarch64_be-linux-gnu', 64, 'ret', 1027),
            ('riscv64-linux-gnu', 64, 'ret', 3),
            ('riscv32-linux-gnu', 32, 'ret', 3),
            ('arm-linux-gnueabi', 32, 'bx lr', 23),
        ]:
            with self.subTest(target=target):
                word = '.quad' if bits == 64 else '.long'
                obj = self.obj('cross', '.text\n.globl _start\n_start: '+instruction
                               +'\n.section .rt,"aw",%progbits\n'+word+' _start+4\n', target=target)
                script = self.script()
                flags = ['-pie', '--no-dynamic-linker', '-T', script]
                result, image = self.link('bald', [obj], flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = elf(image)
                symbols = elf_symbols(parsed)
                self.assertEqual(records(parsed, '.rt_rel'), [(parsed['sections']['.rt'][0][3], relative, symbols['_start'][0]+4)])
                self.compare('bald', [obj], flags)
                self.compare('bald', [obj], flags)

    def test_changed_owned_addends_match_fresh_and_reference(self):
        obj = self.fixture()
        script = self.script()
        flags = ['-pie', '--no-dynamic-linker', '-z', 'notext', '-T', script]
        self.compare('bald', [obj], flags)
        for addend in (11, 19, 3):
            source = obj.with_suffix('.s')
            text = source.read_text().replace('.quad _start\n', '.quad _start+REPLACEME\n')
            source.write_text(re.sub(r'\.quad _start\+(?:REPLACEME|11|19|3)\n', '.quad _start+'+str(addend)+'\n', text))
            self.checked(['clang', '-c', source, '-o', obj])
            image, _ = self.compare('bald', [obj], flags)
            parsed = elf(image)
            self.assertEqual(records(parsed, '.rt_rel')[0][2], elf_symbols(parsed)['_start'][0]+addend)
            for parsed in self.images([obj], script):
                self.assertEqual(records(parsed, '.rt_rel')[0][2], elf_symbols(parsed)['_start'][0]+addend)

    def test_emit_relocs_keeps_static_and_dynamic_records_distinct(self):
        obj = self.fixture()
        for parsed in self.images([obj], self.script(), extra=['--emit-relocs']):
            self.assertEqual(len(records(parsed, '.rt_rel')), 2)
            self.assertEqual(len(records(parsed, '.rela.dyn')), 1)
            self.assertIn('.rela.rt', parsed['sections'])
            self.assertFalse(parsed['sections']['.rela.rt'][0][2] & 2)

    def test_lld_continues_to_pool_records(self):
        obj = self.fixture()
        for parsed in self.images([obj], self.script(), flavor='ld.lld'):
            symbols = elf_symbols(parsed)
            self.assertEqual(symbols['__rt_rel_stop'][0] - symbols['__rt_rel_start'][0], 0)
            self.assertEqual(len(records(parsed, '.rela.dyn')), 3)

    def test_native_loader_applies_claimed_records(self):
        interpreter = Path('/lib64/ld-linux-x86-64.so.2')
        if not interpreter.exists():
            self.skipTest('native x86-64 loader unavailable')
        obj = self.obj('runtime', '.text\n.globl _start\n_start:call *pointer(%rip);mov %eax,%edi;mov $60,%eax;syscall\n'
                       'answer:mov $42,%eax;ret\n.section .rt,"aw",@progbits\npointer:.quad answer\n')
        script = self.root/'insert.ld'
        script.write_text('SECTIONS { .rt_rel : { *(.rela.rt) } } INSERT BEFORE .rela.dyn;')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-pie', '--dynamic-linker='+str(interpreter), '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = self.tool([image])
            self.assertEqual(result.returncode, 42, result.stderr)


if __name__ == '__main__':
    unittest.main()
