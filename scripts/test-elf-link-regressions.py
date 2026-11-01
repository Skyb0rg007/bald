#!/usr/bin/env -S uv run --managed-python --script
"""ELF TLS and branch regressions through actual objects and final images.

Pass a linker binary; the tests also accept the unmodified baseline to prove
sensitivity. Cross-target checks require clang, not a cross runtime/sysroot.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.endian = '<' if self.data[5] == 1 else '>'
        self.wide = self.data[4] == 2
        header = struct.unpack_from(self.endian + ('HHIQQQIHHHHHH' if self.wide else 'HHIIIIIHHHHHH'), self.data, 16)
        shoff, stride, count, names = header[5], header[10], header[11], header[12]
        rows = [struct.unpack_from(self.endian + ('IIQQQQIIQQ' if self.wide else 'IIIIIIIIII'), self.data, shoff + i * stride) for i in range(count)]
        strings = self.data[rows[names][4]:rows[names][4] + rows[names][5]]
        self.sections = {strings[row[0]:].split(b'\0')[0].decode(): row for row in rows}
        self.symbols = {}
        for row in rows:
            if row[1] != 2:
                continue
            names = rows[row[6]]
            strings = self.data[names[4]:names[4] + names[5]]
            for at in range(row[4], row[4] + row[5], row[9]):
                sym = struct.unpack_from(self.endian + ('IBBHQQ' if self.wide else 'IIIBBH'), self.data, at)
                name = strings[sym[0]:].split(b'\0')[0].decode()
                self.symbols[name] = sym[4] if self.wide else sym[1]

    def section(self, name):
        row = self.sections[name]
        return self.data[row[4]:row[4] + row[5]]

    def words(self, name='.text'):
        data = self.section(name)
        return [struct.unpack_from(self.endian + 'I', data, at)[0] for at in range(0, len(data) - 3, 4)]


class Linking(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-elf-regressions-')
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, args, success=True):
        result = subprocess.run(list(map(str, args)), cwd=self.directory, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def obj(self, source, target):
        path = self.directory / 'input.s'
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool(['clang', '-target', target, '-c', path, '-o', obj])
        return obj

    def link(self, obj, *flags, success=True):
        out = self.directory / 'image'
        result = self.tool([BINARY, '--no-fork', '--threads=1', *flags, obj, '-o', out], success)
        return Image(out) if success else result

    def test_i386_negated_tls_offset_adds_the_relocation_addend(self):
        obj = self.obj('.text\n.globl _start\n_start: .long 7\n.reloc _start,R_386_TLS_LE_32,var\n'
                       '.section .tdata,"awT",@progbits\n.type var,@tls_object\nvar:.long 1\n', 'i386-linux-gnu')
        self.assertEqual(self.link(obj).words()[0], 11)

    def i386_sequence(self, gd, callee, addend=-4, truncated=False):
        # No assembler relaxation: write the exact REL fields and relocation
        # records, so truncation and noncanonical resolver calls stay observable.
        lea = '.byte 0x8d,0x04,0x1d' if gd else '.byte 0x8d,0x83'
        field = 3 if gd else 2
        family = 'GD' if gd else 'LDM'
        tail = '.byte 0' if truncated else f'.long {addend}\nret\n.globl {callee}\n{callee}: ret'
        source = (f'.text\n.globl _start\n_start: {lea}\n.long 0\n.byte 0xe8\n{tail}\n'
                  f'.reloc _start+{field},R_386_TLS_{family},var\n'
                  f'.reloc _start+{field+5},R_386_PLT32,{callee}\n'
                  '.section .tdata,"awT",@progbits\n.type var,@tls_object\nvar:.long 1\n')
        obj = self.obj(source, 'i386-linux-gnu')
        if truncated:
            result = self.link(obj, success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('panicked', result.stderr)
            self.assertNotIn('internal-invariant', result.stderr)
        else:
            image = self.link(obj)
            data = image.section('.text')
            self.assertEqual(data[0], 0x8d, 'an unrecognized resolver call must remain intact')
            self.assertEqual(data[field + 4], 0xe8)
            delta = struct.unpack_from('<i', data, field + 5)[0]
            destination = image.symbols['_start'] + field + 9 + delta
            self.assertEqual(destination, image.symbols[callee] + addend + 4)

    def test_i386_gd_preserves_unrelated_calls(self):
        self.i386_sequence(True, 'other')

    def test_i386_ld_preserves_unrelated_calls(self):
        self.i386_sequence(False, 'other')

    def test_i386_gd_preserves_nonentry_resolver_calls(self):
        self.i386_sequence(True, '___tls_get_addr', addend=0)

    def test_i386_ld_preserves_nonentry_resolver_calls(self):
        self.i386_sequence(False, '___tls_get_addr', addend=0)

    def test_i386_gd_truncated_call_is_a_diagnostic(self):
        self.i386_sequence(True, '___tls_get_addr', truncated=True)

    def test_i386_ld_truncated_call_is_a_diagnostic(self):
        self.i386_sequence(False, '___tls_get_addr', truncated=True)

    def i386_versioned_resolver(self, gd):
        field = 3 if gd else 2
        lea = '.byte 0x8d,0x04,0x1d' if gd else '.byte 0x8d,0x83'
        family = 'GD' if gd else 'LDM'
        obj = self.obj(f'.text\n.globl _start,impl\n_start: {lea}\n.long 0\n.byte 0xe8\n.long -4\nret\n'
                       f'.reloc _start+{field},R_386_TLS_{family},var\n'
                       f'.reloc _start+{field+5},R_386_PLT32,legacy\nimpl:ret\n'
                       '.symver legacy, ___tls_get_addr@TEST\n.symver impl, ___tls_get_addr@TEST\n'
                       '.section .tdata,"awT",@progbits\n.type var,@tls_object\nvar:.long 1\n', 'i386-linux-gnu')
        self.assertEqual(self.link(obj).section('.text')[:6], bytes.fromhex('65a100000000'))

    def test_i386_versioned_gd_resolver_still_relaxes(self):
        self.i386_versioned_resolver(True)

    def test_i386_versioned_ld_resolver_still_relaxes(self):
        self.i386_versioned_resolver(False)

    def test_arm_prel31_wraps_in_the_32_bit_address_space(self):
        obj = self.obj('.text\n.globl _start\n_start: .word 0\n.reloc _start,R_ARM_PREL31,target\n', 'arm-linux-gnueabi')
        image = self.link(obj, '-Ttext=0xfffff000', '--defsym=target=0x20', '--defsym=wrapped=0x100000020')
        self.assertEqual(image.words()[0], 0x1020)
        self.assertEqual(image.symbols['wrapped'], 0x20)

    def test_ppc32_short_branch_wraps_in_the_32_bit_address_space(self):
        obj = self.obj('.text\n.globl _start\n_start: beq target\n', 'powerpc-linux-gnu')
        image = self.link(obj, '-Ttext=0xfffff000', '--defsym=target=0x20', '--defsym=wrapped=0x100000020')
        self.assertEqual(image.words()[0], 0x41821020)
        self.assertEqual(image.symbols['wrapped'], 0x20)

    def hint(self, wide, absolute, taken, backwards):
        triple = 'powerpc64le-linux-gnu' if wide else 'powerpc-linux-gnu'
        prefix = 'PPC64' if wide else 'PPC'
        kind = ('ADDR14' if absolute else 'REL14') + ('_BRTAKEN' if taken else '_BRNTAKEN')
        target = 0x10 if absolute else 0xfff0 if backwards else 0x10010
        initial = 0x41a20000 if not wide and absolute and taken else 0x41820000
        initial |= 2 if absolute else 0  # AA selects an absolute branch.
        obj = self.obj(f'.text\n.globl _start\n_start: .long {initial:#x}\n.reloc _start,R_{prefix}_{kind},target\n', triple)
        image = self.link(obj, '-Ttext=0x10000', f'--defsym=target={target:#x}')
        displacement = target if absolute else target - 0x10000
        hint = (int(taken) << 21 | 2 << 21) if wide else int(taken ^ (target < 0x10000)) << 21
        self.assertEqual(image.words()[0], 0x41820000 | hint | (displacement & 0xfffc) | (2 if absolute else 0))

    def test_ppc32_absolute_taken_hint(self):
        self.hint(False, True, True, False)

    def test_ppc32_absolute_not_taken_hint(self):
        self.hint(False, True, False, False)

    def test_ppc32_relative_taken_hint(self):
        self.hint(False, False, True, False)

    def test_ppc32_relative_not_taken_hint(self):
        self.hint(False, False, False, True)

    def test_ppc64_absolute_taken_hint(self):
        self.hint(True, True, True, False)

    def test_ppc64_absolute_not_taken_hint(self):
        self.hint(True, True, False, False)

    def test_ppc64_relative_taken_hint(self):
        self.hint(True, False, True, False)

    def test_ppc64_relative_not_taken_hint(self):
        self.hint(True, False, False, True)

    def test_ppc64_conditional_branch_uses_local_entry(self):
        obj = self.obj('.text\n.abiversion 2\n.globl _start,callee\n_start: beq callee\nblr\n'
                       '.type callee,@function\ncallee: nop\nnop\n.localentry callee,8\nli 3,42\nblr\n', 'powerpc64le-linux-gnu')
        self.assertEqual(self.link(obj).words()[0], 0x41820010)

    def test_ppc64v1_conditional_branch_reaches_descriptor_code(self):
        obj = self.obj('.text\n.abiversion 1\n.globl _start,code,target\n_start: beq target\nblr\n'
                       'code: li 3,42\nblr\n.section .opd,"aw",@progbits\n.p2align 3\n'
                       '.type target,@function\ntarget: .quad code,.TOC.,0\n', 'powerpc64-linux-gnu')
        self.assertEqual(self.link(obj).words()[0], 0x41820008)

    def test_ppc64_forced_pcrel_thunk_still_sets_r12(self):
        obj = self.obj('.text\n.abiversion 2\n.globl _start,callee\n'
                       '_start: .long 0x48000001\n.reloc _start,R_PPC64_REL24_NOTOC,callee\n'
                       'blr\n.type callee,@function\ncallee: nop\nnop\n.localentry callee,8\nblr\n', 'powerpc64le-linux-gnu')
        image = self.link(obj, "--power10-stubs=yes")
        words = image.words()
        offset = words[0] & 0x03fffffc
        self.assertNotEqual(image.symbols['_start'] + offset, image.symbols['callee'])
        thunk = words[offset // 4:]
        self.assertEqual(thunk[0] & 0xfffc0000, 0x06100000 & 0xfffc0000)
        self.assertEqual(thunk[1] & 0xffff0000, 0x39800000)

    def test_ppc64_forced_save_thunk_still_preserves_r2(self):
        obj = self.obj('.text\n.abiversion 2\n.globl _start,callee\n_start: bl callee\nnop\nblr\n'
                       '.type callee,@function\ncallee: li 3,42\n.localentry callee,1\nblr\n', 'powerpc64le-linux-gnu')
        image = self.link(obj)
        words = image.words()
        offset = words[0] & 0x03fffffc
        self.assertEqual(words[offset // 4], 0xf8410018)
        self.assertEqual(words[1], 0xe8410018)

    def test_ppc64_complete_initial_exec_sequence_still_relaxes(self):
        obj = self.obj('.text\n.abiversion 2\n.globl _start\n'
                       '_start: ld 3,var@got@tprel(2)\nadd 3,3,var@tls\nblr\n'
                       '.section .tdata,"awT",@progbits\n.globl var\n.type var,@tls_object\nvar:.long 1\n', 'powerpc64le-linux-gnu')
        words = self.link(obj).words()
        self.assertEqual(words[0], 0x3c6d0000)
        self.assertEqual(words[1], 0x38639000)

    def ppc_mixed_dynamic_tls(self, kind, versioned=False):
        unmarked = 'legacy' if versioned else '__tls_get_addr'
        aliases = ('.globl impl\nimpl: blr\n.symver legacy, __tls_get_addr@TEST\n'
                   '.symver impl, __tls_get_addr@TEST\n') if versioned else ''
        source = ('.text\n.abiversion 2\n.globl _start\n_start:\n'
                  f'addi 3,2,var@got@{kind}\nbl __tls_get_addr(var@{kind})\nnop\n'
                  f'addi 3,2,var@got@{kind}\nbl {unmarked}\nnop\nblr\n'
                  '.globl __tls_get_addr\n__tls_get_addr: blr\n'
                  + aliases +
                  '.section .tdata,"awT",@progbits\n.globl var\n.type var,@tls_object\nvar:.long 1\n')
        image = self.link(self.obj(source, 'powerpc64le-linux-gnu'))
        words = image.words()
        for index in [0, 3]:
            self.assertEqual(words[index] & 0xffff0000, 0x38620000, 'a kept resolver needs its tls_index address')
        for index in [1, 4]:
            self.assertEqual(words[index] & 0xfc000003, 0x48000001, 'both resolver calls must remain')

    def test_ppc64_mixed_marked_and_unmarked_gd_keeps_both_indices(self):
        self.ppc_mixed_dynamic_tls('tlsgd')

    def test_ppc64_mixed_marked_and_unmarked_ld_keeps_both_indices(self):
        self.ppc_mixed_dynamic_tls('tlsld')

    def test_ppc64_mixed_versioned_gd_keeps_both_indices(self):
        self.ppc_mixed_dynamic_tls('tlsgd', versioned=True)

    def test_ppc64_mixed_versioned_ld_keeps_both_indices(self):
        self.ppc_mixed_dynamic_tls('tlsld', versioned=True)

    def ppc_initial_exec(self, mixed):
        body = 'ld 3,var@got@tprel(2)\nadd 3,3,13\n'
        if mixed:
            body = 'ld 3,var@got@tprel(2)\nadd 3,3,var@tls\n' + body
        obj = self.obj('.text\n.abiversion 2\n.globl _start\n_start:\n' + body + 'blr\n'
                       '.section .tdata,"awT",@progbits\n.globl var\n.type var,@tls_object\nvar:.long 1\n', 'powerpc64le-linux-gnu')
        words = self.link(obj).words()
        for index in ([0, 2] if mixed else [0]):
            self.assertEqual(words[index] >> 26, 58, 'keep the load when its TP use cannot be rewritten')
            self.assertEqual(words[index + 1], 0x7c636a14)

    def test_ppc64_initial_exec_without_a_use_marker_keeps_its_load(self):
        self.ppc_initial_exec(False)

    def test_ppc64_mixed_initial_exec_markers_keep_all_loads(self):
        self.ppc_initial_exec(True)

    def test_ppc64_far_thunk_preserves_the_high_address_bit(self):
        obj = self.obj('.text\n.abiversion 2\n.globl _start\n_start: bl target\n', 'powerpc64le-linux-gnu')
        image = self.link(obj, '-Ttext=0x10000', '--defsym=target=0xfffffffffffffffc')
        words = image.words()
        # Follow the branch, then evaluate the emitted TOC-relative thunk's
        # addis/ori/rldicr/oris/ori sequence, independently of its tag encoding.
        offset = words[0] & 0x03fffffc
        thunk = words[offset // 4:]
        if len(thunk) >= 6 and thunk[2] == 0x798c07c6:
            value = ((thunk[0] & 0xffff) << 48 | (thunk[1] & 0xffff) << 32
                     | (thunk[3] & 0xffff) << 16 | thunk[4] & 0xffff)
            toc = image.symbols.get('.TOC.', 0x8000)
            self.assertEqual((value + toc) & ((1 << 64) - 1), (1 << 64) - 4)
        else:
            # A direct wrapped branch is also a correct implementation.
            displacement = (offset ^ 0x02000000) - 0x02000000
            self.assertEqual((0x10000 + displacement) & ((1 << 64) - 1), (1 << 64) - 4)


if __name__ == '__main__':
    unittest.main()
