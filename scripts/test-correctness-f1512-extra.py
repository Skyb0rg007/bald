#!/usr/bin/env python3
"""GNU script claims of per-input dynamic relocations (F1512)."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols

Audit.binary=Path(sys.argv.pop(1)).resolve()

class DynamicRelocationInputs(Audit):
    def test_gnu_script_claims_only_the_target_inputs_relocations(self):
        obj=self.obj('dynamic', '.text\n.globl _start\n_start: ret\n.section .rt,"aw",@progbits\n.quad _start\n.quad tab\n.data\ntab: .quad _start\n')
        script=self.root/'dynamic.ld'
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rt : { *(.rt) } .data : { *(.data*) } .rt_rel : { __rt_rel_start = .; *(.rel*.rt) __rt_rel_stop = .; } .rela.dyn : { *(.rela*) } }')
        for reference in (True,False):
            result,image=self.link('bald',[obj],['-pie','--no-dynamic-linker','-z','notext','-T',script],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            parsed=elf(image)
            symbols=elf_symbols(parsed)
            self.assertEqual(symbols['__rt_rel_stop'][0]-symbols['__rt_rel_start'][0],48)
            row,data=parsed['sections']['.rt_rel']
            self.assertEqual(row[1],4)
            rt=parsed['sections']['.rt'][0]
            self.assertEqual([struct.unpack_from('<Q',data,i)[0] for i in (0,24)],[rt[3],rt[3]+8])
            self.assertEqual(parsed['sections']['.rela.dyn'][0][5],24)

    def script(self, body):
        path = self.root / 'dynamic.ld'
        path.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } '
                        '.rt : { *(.rt) } .data : { *(.data*) } ' + body + ' }')
        return path

    def records(self, image, name):
        parsed = elf(image)
        row, data = parsed['sections'][name]
        word = 'Q' if parsed['bits'] == 64 else 'I'
        return parsed, [struct.unpack_from(parsed['endian'] + word, data, i)[0]
                        for i in range(0, len(data), row[9])]

    def tags(self, parsed):
        data = parsed['sections']['.dynamic'][1]
        word = 'Q' if parsed['bits'] == 64 else 'I'
        stride = parsed['bits'] // 4
        return dict(struct.unpack_from(parsed['endian'] + word * 2, data, i)
                    for i in range(0, len(data), stride))

    def test_same_host_preserves_boundaries_and_loader_range(self):
        obj = self.obj('same', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.quad _start\n'
                       '.data\n.quad _start\n')
        script = self.script('.rela.dyn : { begin = .; *(.rela.rt) end = .; *(.rela*) }')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker',
                                      '-z', 'notext', '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed, offsets = self.records(image, '.rela.dyn')
            symbols = elf_symbols(parsed)
            self.assertEqual(symbols['end'][0] - symbols['begin'][0], 24)
            self.assertEqual(offsets, [parsed['sections']['.rt'][0][3], parsed['sections']['.data'][0][3]])
            self.assertEqual(symbols['begin'][0], parsed['sections']['.rela.dyn'][0][3])
            tags = self.tags(parsed)
            self.assertEqual(tags[7], parsed['sections']['.rela.dyn'][0][3])
            self.assertEqual(tags[8], 48)

    def test_multiple_inputs_symbolic_and_retained_edits(self):
        first = self.obj('first', '.section .rt,"aw",@progbits\n.quad external+5\n')
        second = self.obj('second', '.section .rt,"aw",@progbits\n.quad external+7\n')
        script = self.script('.rt_rel : { begin = .; *(.rela.rt) end = .; } '
                             '.rela.dyn : { *(.rela*) }')
        flags = ['-shared', '-z', 'notext', '-T', script, '--spare-dynamic-tags=0']
        reference, ref = self.link('bald', [first, second], flags, output='ref', reference=True)
        self.assertEqual(reference.returncode, 0, reference.stderr.decode())
        for i in range(3):
            if i == 2:
                self.obj('second', '.section .rt,"aw",@progbits\n.quad external+19\n')
            image, _ = self.compare('bald', [first, second], flags)
            parsed, offsets = self.records(image, '.rt_rel')
            self.assertEqual(len(offsets), 2)
            row, data = parsed['sections']['.rt_rel']
            self.assertEqual(sorted(struct.unpack_from('<q', data, at)[0]
                                    for at in (16, 40)), [5, 19 if i == 2 else 7])
            tags = self.tags(parsed)
            self.assertEqual(tags[7], row[3])
            self.assertEqual(tags[8], 48)

    def test_rel32_and_big_endian_records(self):
        for target, machine, word, stride in [
                ('i386-linux-gnu', 'elf_i386', '.long', 8),
                ('aarch64_be-linux-gnu', 'aarch64linuxb', '.quad', 24)]:
            with self.subTest(target=target):
                obj = self.obj('arch', '.text\n.globl _start\n_start: nop\n'
                               '.section .rt,"aw",@progbits\n' + word + ' _start\n'
                               '.data\n' + word + ' _start\n', target=target)
                script = self.script('.rt_rel : { begin = .; *(.rel*.rt) end = .; } ' +
                                     ('.rel.dyn' if stride == 8 else '.rela.dyn') + ' : { *(.rel*) }')
                result, image = self.link('bald', [obj], ['-m', machine, '-pie',
                                          '--no-dynamic-linker', '-z', 'notext', '-T', script])
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                parsed, offsets = self.records(image, '.rt_rel')
                self.assertEqual(offsets, [parsed['sections']['.rt'][0][3]])
                row = parsed['sections']['.rt_rel'][0]
                self.assertEqual(row[5], stride)
                symbols = elf_symbols(parsed)
                self.assertEqual(symbols['end'][0] - symbols['begin'][0], stride)
                tags = self.tags(parsed)
                self.assertEqual(tags[17 if stride == 8 else 7], row[3])
                self.assertEqual(tags[18 if stride == 8 else 8], stride * 2)

    def test_discard_only_claimed_records(self):
        obj = self.obj('discard', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.quad _start\n'
                       '.data\n.quad _start\n')
        script = self.script('/DISCARD/ : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker',
                                      '-z', 'notext', '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed, offsets = self.records(image, '.rela.dyn')
            self.assertEqual(offsets, [parsed['sections']['.data'][0][3]])

    def test_relr_packing_does_not_duplicate_claimed_records(self):
        obj = self.obj('relr', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.balign 8\n.quad _start\n'
                       '.data\n.balign 8\n.quad _start\n')
        script = self.script('.rt_rel : { begin = .; *(.rela.rt) end = .; } '
                             '.rela.dyn : { *(.rela*) }')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker',
                                      '-z', 'notext', '-z', 'pack-relative-relocs',
                                      '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed = elf(image)
            symbols = elf_symbols(parsed)
            self.assertEqual(symbols['end'][0] - symbols['begin'][0], 0)
            self.assertGreater(parsed['sections']['.relr.dyn'][0][5], 0)
            if '.rt_rel' in parsed['sections']:
                self.assertEqual(parsed['sections']['.rt_rel'][0][5], 0)

    def test_scripted_table_is_consumed_by_native_loader(self):
        obj = self.obj('runtime', '.text\n.globl run\nrun: mov hp(%rip),%rax\n'
                       'mov (%rax),%eax\nret\n.section .rt,"aw",@progbits\n'
                       '.hidden hp\nhp: .quad datum\n.data\n.hidden datum\ndatum: .quad 42\n')
        script = self.script('.rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-shared', '-z', 'notext',
                                      '--spare-dynamic-tags=0', '-z', 'noexecstack', '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed = elf(image)
            self.assertEqual(parsed['sections']['.rt_rel'][0][5], 24)
            result = self.tool([sys.executable, '-c',
                               'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).run()==42', image])
            self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_large_parallel_placement_keeps_input_ownership(self):
        obj = self.obj('large', '.text\n.globl _start\n_start: ret\n' + ''.join(
            f'.section .data.part{i},"aw",@progbits\n.quad _start\n' for i in range(4096)))
        script = self.script('.selected : { begin = .; *(.rela.data.part7) end = .; } '
                             '.rela.dyn : { *(.rela*) }')
        result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker', '-z',
                                  'notext', '-T', script])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        parsed, offsets = self.records(image, '.selected')
        self.assertEqual(len(offsets), 1)
        self.assertEqual(parsed['sections']['.rela.dyn'][0][5], 4095 * 24)
        symbols = elf_symbols(parsed)
        self.assertEqual(symbols['end'][0] - symbols['begin'][0], 24)

    def test_authenticated_records_keep_their_input(self):
        obj = self.obj('auth', '.text\n.globl _start\n_start: ret\ntarget: ret\n'
                       '.section .rt,"aw",@progbits\n.quad 0xf123456711223344\n'
                       '.reloc .-8,R_AARCH64_ABS64,target\n', target='aarch64-linux-gnu')
        data = bytearray(obj.read_bytes())
        shoff = struct.unpack_from('<Q', data, 40)[0]
        for i in range(struct.unpack_from('<H', data, 60)[0]):
            row = struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64)
            if row[1] == 4:
                for at in range(row[4], row[4] + row[5], 24):
                    info = struct.unpack_from('<Q', data, at + 8)[0]
                    struct.pack_into('<Q', data, at + 8, (info & ~0xffffffff) | 580)
        obj.write_bytes(data)
        script = self.script('.rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        for extra in ([], ['-z', 'pack-relative-relocs']):
            result, image = self.link('bald', [obj], ['-m', 'aarch64linux', '-pie',
                                      '--no-dynamic-linker', '-z', 'notext', '-T', script, *extra])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            parsed, offsets = self.records(image, '.rt_rel')
            self.assertEqual(offsets, [parsed['sections']['.rt'][0][3]])
            info = struct.unpack_from('<Q', parsed['sections']['.rt_rel'][1], 8)[0]
            self.assertEqual(info, 1041)

    def test_relative_record_addends_survive_retained_edits(self):
        script = self.script('.rt_rel : { begin = .; *(.rela.rt) end = .; } '
                             '.rela.dyn : { *(.rela*) }')
        for addend in (5, 5, 19, 27):
            obj = self.obj('relative', '.text\n.globl _start\n_start: ret\n'
                           f'.section .rt,"aw",@progbits\n.quad _start+{addend}\n')
            image, _ = self.compare('bald', [obj], ['-pie', '--no-dynamic-linker',
                                    '-z', 'notext', '-T', script])
            parsed = elf(image)
            value = struct.unpack_from('<q', parsed['sections']['.rt_rel'][1], 16)[0]
            self.assertEqual(value, parsed['sections']['.text'][0][3] + addend)

    def test_filename_claim_and_crel_inputs(self):
        for flags in ([], ['-Wa,--allow-experimental-crel,--crel']):
            with self.subTest(flags=flags):
                first = self.obj('first', '.text\n.globl _start\n_start: ret\n'
                                 '.section .rt,"aw",@progbits\n.quad _start\n', flags=flags)
                second = self.obj('second', '.section .rt,"aw",@progbits\n.quad _start\n', flags=flags)
                script = self.script('.first_rel : { *first.o(.rela.rt) } '
                                     '.rela.dyn : { *(.rela*) }')
                result, image = self.link('bald', [first, second], ['-pie',
                                          '--no-dynamic-linker', '-z', 'notext', '-T', script])
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                parsed, offsets = self.records(image, '.first_rel')
                self.assertEqual(offsets, [parsed['sections']['.rt'][0][3], parsed['sections']['.rt'][0][3] + 8])
                if '.rela.dyn' in parsed['sections']:
                    self.assertEqual(parsed['sections']['.rela.dyn'][0][5], 0)

    def test_unapplied_group_only_relocations_leave_content_zero(self):
        obj = self.obj('unapplied', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.quad _start+7\n')
        script = self.script('.rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker', '-z',
                                  'notext', '--no-apply-dynamic-relocs', '-T', script])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        parsed = elf(image)
        self.assertEqual(parsed['sections']['.rt'][1], bytes(8))
        value = struct.unpack_from('<q', parsed['sections']['.rt_rel'][1], 16)[0]
        self.assertEqual(value, parsed['sections']['.text'][0][3] + 7)

    def test_generic_pool_retains_its_relative_prefix_tag(self):
        obj = self.obj('pool', '.text\n.globl _start\n_start: ret\n.data\n.quad _start\n')
        script = self.script('.rela.dyn : { *(.rela*) }')
        for reference in (True, False):
            result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker',
                                      '-z', 'notext', '-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(self.tags(elf(image))[0x6ffffff9], 1)

    def test_big_endian_shared_host_swaps_each_record_once(self):
        obj = self.obj('big-host', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.quad _start\n.data\n.quad _start\n',
                       target='aarch64_be-linux-gnu')
        script = self.script('.rela.dyn : { begin = .; *(.rela.rt) end = .; *(.rela*) }')
        result, image = self.link('bald', [obj], ['-m', 'aarch64linuxb', '-pie',
                                  '--no-dynamic-linker', '-z', 'notext', '-T', script])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        parsed, offsets = self.records(image, '.rela.dyn')
        self.assertEqual(offsets, [parsed['sections']['.rt'][0][3], parsed['sections']['.data'][0][3]])
        symbols = elf_symbols(parsed)
        self.assertEqual(symbols['begin'][0], parsed['sections']['.rela.dyn'][0][3])
        self.assertEqual(symbols['end'][0] - symbols['begin'][0], 24)
        self.assertEqual(self.tags(parsed)[8], 48)

    def test_embedded_binary_inputs_have_no_relocation_abi(self):
        obj = self.obj('binary', '.text\n.globl _start\n_start: ret\n'
                       '.section .rt,"aw",@progbits\n.quad _start\n')
        blob = self.root / 'payload.bin'
        blob.write_bytes(b'F1512 payload')
        script = self.script('.rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        result, image = self.link('bald', [obj], ['-pie', '--no-dynamic-linker', '-z',
                                  'notext', '-T', script, '-b', 'binary', blob,
                                  '-b', 'elf64-x86-64'])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        parsed, offsets = self.records(image, '.rt_rel')
        self.assertEqual(offsets, [parsed['sections']['.rt'][0][3]])
        self.assertIn(blob.read_bytes(), parsed['sections']['.data'][1])

    def test_symbolic_first_table_does_not_advertise_a_relative_prefix(self):
        obj = self.obj('symbolic-runtime', '.text\n.globl run\nrun: mov hp(%rip),%rax\n'
                       'mov (%rax),%eax\nret\nlocal: ret\n.section .rt,"aw",@progbits\n'
                       '.hidden hp\nhp: .quad datum\n.data\n.globl datum\ndatum: .quad 42\n.quad local\n')
        script = self.script('.rt_rel : { *(.rela.rt) } .rela.dyn : { *(.rela*) }')
        result, image = self.link('bald', [obj], ['-shared', '-z', 'noexecstack', '-T', script])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        parsed = elf(image)
        self.assertEqual(self.tags(parsed).get(0x6ffffff9, 0), 0)
        result = self.tool([sys.executable, '-c',
                           'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).run()==42', image])
        self.assertEqual(result.returncode, 0, result.stderr.decode())

if __name__ == '__main__':
    unittest.main()
