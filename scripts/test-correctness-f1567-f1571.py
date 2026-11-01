#!/usr/bin/env python3
"""Real-object regression coverage for F1567--F1571."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

parser = argparse.ArgumentParser()
parser.add_argument('--bald', required=True, type=Path)
args, rest = parser.parse_known_args()
BALD = args.bald.resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f1567-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ['ld', 'ld.lld', 'arm-linux-gnueabihf-ld', 'aarch64-linux-gnu-ld']:
            (self.root / name).symlink_to(BALD)

    def run_cmd(self, cmd):
        p = subprocess.run(list(map(str, cmd)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': 'off'})
        self.assertEqual(p.returncode, 0, (cmd, p.stdout, p.stderr))
        return p.stdout

    def obj(self, name, text, target=None):
        (self.root / (name + '.s')).write_text(text)
        self.run_cmd(['clang', *(['--target=' + target] if target else []),
                      '-c', name + '.s', '-o', name + '.o'])
        return name + '.o'

    def link(self, inputs, flags=(), driver='ld'):
        self.run_cmd([self.root / driver, *flags, *inputs, '-o', 'out'])
        return Elf(self.root / 'out')

    def test_f1571_archive_expression(self):
        main = self.obj('main', '.globl _start\n_start: ret\n')
        for i in [7, 9]:
            member = self.obj('m' + str(i), f'.data\n.globl s\ns: .quad {i}\n')
            self.run_cmd(['ar', 'rcs', f'lib{i}.a', member])
        (self.root / 'expr.ld').write_text('x = s;')
        for archives, expected in [(['lib7.a', 'lib9.a'], 7), (['lib9.a', 'lib7.a'], 9)]:
            for flags in [['--defsym=x=s'], ['expr.ld']]:
                elf = self.link([main, *archives, *flags], driver='ld.lld')
                symbols = elf.symbols()
                self.assertEqual(symbols['x'][0], symbols['s'][0])
                self.assertEqual(elf.bytes_at(symbols['x'][0], 8), struct.pack('<Q', expected))

    def test_f1568_icf_optimization(self):
        obj = self.obj('merge', '.globl _start\n_start: ret\n.section .text.f,"ax"\nf: ret\n.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "hello"\n.asciz "hello"\n.section .rodata.cst8,"aM",@progbits,8\n.quad 7,7\n')
        for icf in ['all', 'safe']:
            for opt in ['0', '1', '2']:
                for gc in [[], ['--gc-sections']]:
                    elf = self.link([obj], [f'--icf={icf}', '-O' + opt, *gc], 'ld.lld')
                    if not gc:
                        self.assertEqual(elf.sections['.rodata'][5], 28 if opt == '0' else 14)

    def test_f1567_thumb_untyped(self):
        for branch in ['bl', 'b.w', 'beq.w', 'b.n', 'beq.n']:
            instruction = {'b.n': '.hword 0xe7fe\n.reloc .-2, R_ARM_THM_JUMP11, lab',
                           'beq.n': '.hword 0xd0fe\n.reloc .-2, R_ARM_THM_JUMP8, lab'}.get(branch, branch + ' lab')
            obj = self.obj('thumb', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:\n' + instruction + '\n.section .text.x,"ax"\n.thumb\nlab: bx lr\n', 'armv7a-linux-gnueabihf')
            elf = self.link([obj], driver='arm-linux-gnueabihf-ld')
            text = elf.section_bytes(elf.sections['.text'])
            self.assertEqual(elf.sections['.text'][5], 4 if branch.endswith('.n') else 6)
            if branch == 'bl':
                self.assertEqual(struct.unpack_from('<H', text, 2)[0] & 0x1000, 0x1000)  # BL, not BLX

    def test_f1567_global_untyped(self):
        main = self.obj('caller', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start: bl lab\n', 'armv7a-linux-gnueabihf')
        target = self.obj('callee', '.syntax unified\n.thumb\n.globl lab\nlab: bx lr\n', 'armv7a-linux-gnueabihf')
        elf = self.link([main, target], driver='arm-linux-gnueabihf-ld')
        text = elf.section_bytes(elf.sections['.text'])
        self.assertEqual(struct.unpack_from('<H', text, 2)[0] & 0x1000, 0x1000)

    def test_f1567_absolute_interworking_preserved(self):
        obj = self.obj('rom', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start: bl rom_entry\n.section .text.rom,"ax"\n.arm\n.globl rom\n.type rom,%function\nrom: bx lr\n', 'armv7a-linux-gnueabihf')
        elf = self.link([obj], ['--defsym=rom_entry=rom'], 'arm-linux-gnueabihf-ld')
        text = elf.section_bytes(elf.sections['.text'])
        self.assertEqual(struct.unpack_from('<H', text, 2)[0] & 0x1000, 0)

    def test_f1567_odd_literal(self):
        for state, insn in [('arm', 'ldrb'), ('thumb', 'ldrb.w')]:
            obj = self.obj('literal', f'.syntax unified\n.{state}\n.globl _start\n.type _start,%function\n' + ('.thumb_func\n' if state == 'thumb' else '') + f'_start:\n {insn} r0, tbl\n nop\n.section .rodata,"a"\n.byte 1\n.globl tbl\n.type tbl,%object\ntbl: .byte 40\n', 'armv7a-linux-gnueabihf')
            elf = self.link([obj], driver='arm-linux-gnueabihf-ld')
            word = elf.section_bytes(elf.sections['.text'])
            imm = struct.unpack_from('<I' if state == 'arm' else '<HH', word)
            delta = (elf.symbols()['tbl'][0] - (elf.sections['.text'][3] + (8 if state == 'arm' else 4)))
            self.assertEqual((imm[0] if state == 'arm' else imm[1]) & 0xfff, delta)

    def test_f1569_dynobj_order(self):
        a = self.obj('a', '.text\n.globl _start\n_start: nop\n.section .a.data,"aw"\nA: .quad _start\n.section .b.data,"aw"\nB: .quad 7\n', 'aarch64-linux-gnu')
        c = self.obj('c', '.section .c.data,"aw"\nC: .quad 9\n', 'aarch64-linux-gnu')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(*.data) } .rela.dyn : { *(.rela*) } }')
        elf = self.link([a, c], ['-pie', '--no-dynamic-linker', '-z', 'notext', '-T', 's.ld'], 'aarch64-linux-gnu-ld')
        syms = elf.symbols()
        # Audit input interleaving independently of metadata orphan placement.
        self.assertEqual([syms[x][0] - syms['A'][0] for x in ['A', 'B', 'C']], [0, 8, 40])
        self.assertEqual(syms['A'][0], elf.sections['.data'][3])

    def test_f1570_tls_retained(self):
        obj = self.obj('tls', '.text\n.globl _start\n_start:\n .inst 0x90000000\n.reloc .-4, R_AARCH64_TLSGD_ADR_PAGE21, tv\n .inst 0x91000000\n.reloc .-4, R_AARCH64_TLSGD_ADD_LO12_NC, tv\n .inst 0x94000000\n.reloc .-4, R_AARCH64_CALL26, __tls_get_addr\n nop\n ret\n.section .tdata,"awT",@progbits\n.globl tv\ntv: .word 5\n', 'aarch64-linux-gnu')
        for shared in [False, True]:
            elf = self.link([obj], ['--emit-relocs', '-shared' if shared else '-static'], 'aarch64-linux-gnu-ld')
            records = list(struct.iter_unpack('<QQq', elf.section_bytes(elf.sections['.rela.text'])))
            call = records[2]
            self.assertEqual(call[1] & 0xffffffff, 283 if shared else 0)
            if not shared:
                self.assertEqual(call[1:], (0, 0))
                self.assertEqual(elf.bytes_at(call[0], 4), struct.pack('<I', 0xd53bd041))

    def test_f1570_tls_initial_exec_retained(self):
        provider = self.obj('provider', '.section .tdata,"awT",@progbits\n.globl tv\n.type tv,%tls_object\ntv: .word 5\n', 'aarch64-linux-gnu')
        self.link([provider], ['-shared'], 'aarch64-linux-gnu-ld')
        (self.root / 'libtls.so').write_bytes((self.root / 'out').read_bytes())
        caller = self.obj('caller', '.type tv,%tls_object\n.text\n.globl _start\n_start:\n.inst 0x90000000\n.reloc .-4, R_AARCH64_TLSGD_ADR_PAGE21, tv\n.inst 0x91000000\n.reloc .-4, R_AARCH64_TLSGD_ADD_LO12_NC, tv\n.inst 0x94000000\n.reloc .-4, R_AARCH64_CALL26, __tls_get_addr\nnop\nret\n', 'aarch64-linux-gnu')
        elf = self.link([caller, 'libtls.so'], ['--emit-relocs'], 'aarch64-linux-gnu-ld')
        records = list(struct.iter_unpack('<QQq', elf.section_bytes(elf.sections['.rela.text'])))
        self.assertEqual(records[2][1:], (0, 0))
        self.assertEqual(elf.bytes_at(records[2][0], 4), struct.pack('<I', 0xd53bd041))

if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
