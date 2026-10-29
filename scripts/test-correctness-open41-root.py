#!/usr/bin/env python3
"""Shipping/reference controls for the architecture and output open-41 repairs."""
from pathlib import Path
import shutil
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class RootRepairs(Audit):
    def test_f1277_weak_loongarch_branches_check_range_and_alignment(self):
        for mnemonic, bits in [('bl w', 26), ('beqz $a0,w', 21), ('beq $a0,$a1,w', 16)]:
            obj = self.obj('weak', '.weak w\n.globl _start\n_start:' + mnemonic + '\n', 'loongarch64')
            for flavor in ['bald', 'ld.lld']:
                reference = 'loongarch64-linux-gnu-ld' if flavor == 'bald' else reference_lld('ld.lld')
                for address in ['0x30000010', '0x10000']:
                    success = flavor == 'bald' or address == '0x10000'
                    flags = ['-static', '--image-base=0', '-Ttext=' + address] if flavor == 'ld.lld' else ['-static', '-Ttext=' + address]
                    oracle = self.tool([reference, *flags, obj, '-o', self.root / 'reference'])
                    self.assertEqual(oracle.returncode == 0, success, oracle.stderr.decode())
                    if REFERENCE_ONLY:
                        continue
                    for repeat in range(2):
                        image, route = self.compare(flavor, [obj], flags, success=success)
                        if success:
                            facts = elf(image)
                            header, data = facts['sections']['.text']
                            instruction = struct.unpack_from('<I', data)[0]
                            low = (instruction >> 10) & 0xffff
                            immediate = low if bits == 16 else low | ((instruction & (0x3ff if bits == 26 else 0x1f)) << 16)
                            if immediate & (1 << (bits - 1)):
                                immediate -= 1 << bits
                            self.assertEqual(header[3] + 4 * immediate, header[3] if flavor == 'bald' else 0)
                            if repeat:
                                self.assertIn('null-link:', route)
                        else:
                            self.assertIn('branch range', route)
                provider = self.obj('provider', '.section .far,"ax"\n.globl w\nw:ret\n', 'loongarch64')
                for address, success in [('0x60000000', False), ('0x30010000', True)]:
                    script = self.root / 'branch.ld'
                    script.write_text('PHDRS { text PT_LOAD FLAGS(5); far PT_LOAD FLAGS(5); } SECTIONS { .text 0x30000010 : { *(.text) } :text .far ' + address + ' : { *(.far) } :far }\n')
                    flags = ['-static', '-e', '_start', '-T', script]
                    oracle = self.tool([reference, *flags, obj, provider, '-o', self.root / 'defined-reference'])
                    self.assertEqual(oracle.returncode == 0, success, oracle.stderr.decode())
                    if not REFERENCE_ONLY:
                        self.compare(flavor, [obj, provider], flags, success=success)

    def test_f1249_riscv_data_only_exemption_keeps_code_and_dso_checks(self):
        assembler = shutil.which('riscv64-linux-gnu-as')
        linker = shutil.which('riscv64-linux-gnu-ld')
        self.assertIsNotNone(assembler)
        self.assertIsNotNone(linker)
        (self.root / 'fw.bin').write_bytes(b'\x07firmware\0')
        blob = self.root / 'blob.o'
        self.checked([linker, '-r', '-b', 'binary', 'fw.bin', '-o', blob])
        code = self.root / 'code.o'
        source = self.root / 'code.s'
        source.write_text('.globl _start\n_start:la a0,_binary_fw_bin_start\nlbu a0,0(a0)\nli a7,93\necall\n')
        self.checked([assembler, '-march=rv64gc', '-mabi=lp64d', source, '-o', code])
        for objects in [[code, blob], [blob, code]]:
            for partial in [False, True]:
                flags = ['-r'] if partial else ['-e', '_start']
                self.checked([linker, *flags, *objects, '-o', self.root / 'reference'])
                expected_flags = elf(self.root / 'reference')['flags']
                if REFERENCE_ONLY:
                    continue
                for repeat in range(2):
                    image, route = self.compare('bald', objects, flags)
                    self.assertEqual(elf(image)['flags'], expected_flags)
                    if repeat:
                        self.assertIn('null-link:', route)
                    if not partial:
                        self.assertEqual(self.tool(['qemu-riscv64-static', image]).returncode, 7)
                result, _ = self.link('ld.lld', objects, flags)
                oracle = self.tool([reference_lld('ld.lld'), *flags, *objects, '-o', self.root / 'lld-reference'])
                self.assertNotEqual(oracle.returncode, 0)
                self.assertNotEqual(result.returncode, 0)
        # GNU's exemption does not apply to an empty executable section or DSO.
        source.write_text('.data\n.globl datum\ndatum:.quad 7\n')
        bad = self.root / 'empty-code.o'
        self.checked([assembler, '-march=rv64gc', '-mabi=lp64', source, '-o', bad])
        dso = self.root / 'data.so'
        self.checked([linker, '-shared', bad, '-o', dso])
        for other in [bad, dso]:
            for objects in [[code, other], [other, code]]:
                flags = ['-e', '_start', '--defsym', '_binary_fw_bin_start=0x10000']
                oracle = self.tool([linker, *flags, *objects, '-o', self.root / 'bad-reference'])
                self.assertNotEqual(oracle.returncode, 0)
                if not REFERENCE_ONLY:
                    result, _ = self.link('bald', objects, flags)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'floating-point', result.stderr)

    def test_f1250_partial_groups_have_unique_members_and_remain_consumable(self):
        obj = self.obj('group', '.section .text.one,"axG",@progbits,sig,comdat\n.globl sig\nsig:mov target(%rip),%edi\nmov $60,%eax\nsyscall\n.section .text.two,"axG",@progbits,sig,comdat\n.quad target\n')
        target = self.obj('target', '.data\n.globl target\ntarget:.long 7\n')
        script = self.root / 'merge.ld'
        script.write_text('SECTIONS { .text : { *(.text .text.*) } .data : { *(.data .data.*) } }\n')
        flags = ['-r', '-T', script]
        reference = self.root / 'reference.o'
        self.checked([reference_lld('ld.lld'), *flags, obj, '-o', reference])
        images = [reference]
        if not REFERENCE_ONLY:
            for repeat in range(2):
                image, route = self.compare('ld.lld', [obj], flags)
                if repeat:
                    self.assertIn('null-link:', route)
                images.append(image)
        for i, image in enumerate(images):
            facts = elf(image)
            groups = [raw for header, raw in facts['sections'].values() if header[1] == 17]
            self.assertEqual(len(groups), 1)
            members = struct.unpack('<' + 'I' * (len(groups[0]) // 4), groups[0])[1:]
            self.assertEqual(len(members), len(set(members)))
            # LLD can preserve two distinct relocation sections for the one
            # merged content section; Bald combines their records. Both forms
            # must list each actual section once and be accepted by GNU ld.
            data = facts['data']
            shoff = struct.unpack_from('<Q', data, 40)[0]
            headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + member * 64) for member in members]
            content = [member for member, header in zip(members, headers) if header[1] == 1]
            relocations = [header for header in headers if header[1] == 4]
            self.assertEqual(len(content), 1)
            self.assertTrue(relocations)
            self.assertTrue(all(header[7] == content[0] for header in relocations))
            self.assertEqual(sum(header[5] // header[9] for header in relocations), 2)
            final = self.root / ('final' + str(i))
            self.checked(['ld', '-e', 'sig', image, target, '-o', final])
            self.assertEqual(self.tool([final]).returncode, 7)


if __name__ == '__main__':
    unittest.main()
