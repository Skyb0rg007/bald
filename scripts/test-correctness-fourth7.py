#!/usr/bin/env python3
"""Real-object regressions for frozen fourth-seven scope F1537--F1543."""
import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

P = argparse.ArgumentParser()
P.add_argument('--bald', type=Path, required=True)
args, rest = P.parse_known_args()
BALD = args.bald.resolve()

class FourthSeven(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-fourth7-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld', 'i686-w64-mingw32-ld']:
            (self.root / name).symlink_to(BALD)

    def run_cmd(self, argv, ok=True, cache=False):
        p = subprocess.run([str(x) for x in argv], cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': str(self.root / 'cache') if cache else '0'})
        if ok:
            self.assertEqual(p.returncode, 0, (argv, p.stdout, p.stderr))
        return p

    def obj(self, name, text, assembler='as'):
        src = self.root / (name + '.s')
        src.write_text(text)
        out = self.root / (name + '.o')
        self.run_cmd([assembler, src, '-o', out])
        return out

    def link(self, inputs, flags=(), flavor='ld', ok=True, cache=False):
        return self.run_cmd([self.root / flavor, *flags, *inputs, '-o', self.root / 'out'], ok, cache)

    @staticmethod
    def pe_section(path, name):
        data = path.read_bytes()
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        size = struct.unpack_from('<H', data, pe + 20)[0]
        for i in range(count):
            off = pe + 24 + size + i * 40
            if data[off:off + 8].rstrip(b'\0') == name:
                length, start = struct.unpack_from('<II', data, off + 16)
                return data[start:start + length]
        raise AssertionError(name)

    def test_f1537_gnu_coff_extensions(self):
        for prefix in ['x86_64-w64-mingw32-', 'i686-w64-mingw32-']:
            a = self.obj('fields', '.data\n.globl fields\nfields:\n.byte ext8\n.short ext16\n.long ext32\n.byte target-.\n.short target-.\n.long target-.\n', prefix + 'as')
            b = self.obj('target', '.text\n.globl _start\n_start: ret\n.data\n.globl target\ntarget: .long 42\n', prefix + 'as')
            # Exercise the two extension long forms too: gas normally uses
            # Microsoft's equivalent long relocation numbers.
            data = bytearray(a.read_bytes())
            count, optional = struct.unpack_from('<H', data, 2)[0], struct.unpack_from('<H', data, 16)[0]
            for i in range(count):
                off = 20 + optional + 40 * i
                reloc = struct.unpack_from('<I', data, off + 24)[0]
                n = struct.unpack_from('<H', data, off + 32)[0]
                for j in range(n):
                    at = reloc + 10 * j
                    site = struct.unpack_from('<I', data, at)[0]
                    if site in [3, 10]:
                        struct.pack_into('<H', data, at + 8, 0x11 if site == 3 else 0x14)
            a.write_bytes(data)
            flags = ['--image-base=0x10000', '-e', '_start', '--defsym=ext8=0x56',
                     '--defsym=ext16=0x1234', '--defsym=ext32=0x12345678']
            self.run_cmd([prefix + 'ld', *flags, a, b, '-o', 'ref.exe'])
            expected = self.pe_section(self.root / 'ref.exe', b'.data')[:14]
            for cache in [False, True, True]:
                self.link([a, b], flags, prefix + 'ld', cache=cache)
                self.assertEqual(self.pe_section(self.root / 'out', b'.data')[:14], expected)
            for flag in ['--defsym=ext8=256', '--defsym=ext16=65536']:
                self.assertNotEqual(self.link([a, b], [*flags, flag], prefix + 'ld', ok=False).returncode, 0)
            # Microsoft personality continues to reject GNU-only forms.
            self.assertNotEqual(self.link([a, b], ['-m', 'i386pep' if prefix.startswith('x86') else 'i386pe', *flags], 'ld.lld', ok=False).returncode, 0)

    def test_f1537_i386_rel32_keeps_bfd_wrapping(self):
        prefix = 'i686-w64-mingw32-'
        obj = self.obj('far', '.text\n.globl _start\n_start: call ext32\nret\n', prefix + 'as')
        flags = ['--image-base=0x10000', '-e', '_start', '--defsym=ext32=0xf0000000']
        self.run_cmd([prefix + 'ld', *flags, obj, '-o', 'ref.exe'])
        self.link([obj], flags, prefix + 'ld')
        self.assertEqual(self.pe_section(self.root / 'out', b'.text')[:6],
                         self.pe_section(self.root / 'ref.exe', b'.text')[:6])

    def test_f1538_forced_regular_dso_demand(self):
        lib = self.obj('lib', '.data\n.globl a,b\na: .quad 1\nb: .quad 2\n')
        self.run_cmd(['ld', '-shared', lib, '-soname', 'libx.so', '-o', self.root / 'libx.so'])
        main = self.obj('main', '.weak a\n.globl _start\n.text\n_start: mov pa(%rip),%rax\ntest %rax,%rax\njz bad\nmov (%rax),%rdi\nsub $1,%rdi\njmp done\nbad: mov $10,%rdi\ndone: mov $60,%eax\nsyscall\n.data\npa: .quad a\npb: .quad b\n')
        for option in ['-u', '--require-defined']:
            for inputs in [[option, 'b', main, '--as-needed', self.root / 'libx.so'],
                           [main, '--as-needed', self.root / 'libx.so', option, 'b']]:
                self.link(inputs, ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
                self.run_cmd([self.root / 'out'])
        # A CLI root alone must not make an as-needed DSO needed (F1308).
        root = self.obj('root', '.globl _start\n_start: ret\n')
        self.link([root, '--as-needed', self.root / 'libx.so', '-u', 'b'])
        self.assertNotIn('a', Elf(self.root / 'out').symbols(True))
        self.assertNotIn(b'libx.so', self.run_cmd(['readelf', '-d', self.root / 'out']).stdout)

    def test_f1539_expression_reads_follow_all_inputs(self):
        main = self.obj('main', '.globl _start\n_start: mov $s1,%rax\nmov (%rax),%rdi\nmov $60,%eax\nsyscall\n')
        for binding in ['weak', 'globl']:
            member = self.obj('member', f'.data\n.{binding} s0\ns0: .quad 40\n')
            later = self.obj('later', f'.data\n.{binding} s0\ns0: .quad 90\n')
            archive = self.root / 'liba.a'
            archive.unlink(missing_ok=True)
            self.run_cmd(['ar', 'rcs', archive, member])
            for flags in [['--defsym=s1=s0'], ['-T', self.script('s1 = s0;')]]:
                self.link([main, archive, later], flags, 'ld.lld')
                p = self.run_cmd([self.root / 'out'], ok=False)
                self.assertEqual(p.returncode, 90, p.stderr)
            self.link([main, archive, later, '--defsym=s1=s0'], flavor='ld')
            self.assertEqual(self.run_cmd([self.root / 'out'], ok=False).returncode, 90)
            # Still extract a lazy definition when no later object supplies it.
            self.link([main, archive], ['--defsym=s1=s0'], 'ld.lld')
            self.assertEqual(self.run_cmd([self.root / 'out'], ok=False).returncode, 40)

    def script(self, text):
        path = self.root / 'script.lds'
        path.write_text(text)
        return path

    def test_f1540_whole_object_warnings(self):
        root = self.obj('root', '.globl _start\n_start: call helper\n')
        for alloc in ['', 'a']:
            obj = self.obj('warn', f'.section .gnu.warning,"{alloc}"\n.asciz "file warns"\n.text\n.globl helper\nhelper: ret\n')
            self.run_cmd(['ar', 'rcs', 'libw.a', obj])
            for inp in [obj, self.root / 'libw.a']:
                for gc in [[], ['--gc-sections']]:
                    for cache in [False, True, True]:
                        p = self.link([root, inp], gc, cache=cache)
                        self.assertEqual(p.stderr.count(b'file warns'), 1, (alloc, inp.name, gc, cache, p.stderr))
                        self.assertNotIn('.gnu.warning', Elf(self.root / 'out').sections)
                    p = self.link([root, inp], [*gc, '--fatal-warnings'], ok=False)
                    self.assertNotEqual(p.returncode, 0)
            # Unextracted members do not warn.
            quiet = self.obj('quiet', '.globl _start\n_start: ret\n')
            self.assertNotIn(b'file warns', self.link([quiet, self.root / 'libw.a']).stderr)

    def test_f1540_warning_payload_edits(self):
        root = self.obj('root', '.globl _start\n_start: ret\n')
        for message in ['old message', 'new message']:
            warning = self.obj('warning', '.section .gnu.warning,"a"\n.asciz "' + message + '"\n')
            for _ in range(2):
                p = self.link([root, warning], cache=True)
                self.assertEqual(p.stderr.count(message.encode()), 1, p.stderr)
                self.assertNotIn('.gnu.warning', Elf(self.root / 'out').sections)

    def test_f1541_cref_demangles(self):
        obj = self.obj('cpp', '.globl _start,_Z2f1i\n_start: call _Z2f1i\n_Z2f1i: ret\n')
        for flavor in ['ld', 'ld.lld']:
            for flags, expected in [([], b'f1(int)'), (['--demangle'], b'f1(int)'),
                                    (['--no-demangle'], b'_Z2f1i')]:
                p = self.link([obj], ['--cref', *flags], flavor)
                self.assertIn(expected, p.stdout)

    def test_f1542_first_orphan_does_not_rebase_text(self):
        obj = self.obj('note', '.globl _start\n.text\n_start: mov x(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nx: .long 42\n.section .note.foo,"a",@note\n.long 4,4,1\n.asciz "abc"\n.long 7\n')
        for flags in [[], ['-N'], ['-n'], ['-z', 'noseparate-code']]:
            self.link([obj], flags)
            baseline = Elf(self.root / 'out').symbols()['_start'][0]
            for address in ['0x500000', '0x300000']:
                self.link([obj], [*flags, '--section-start=.note.foo=' + address])
                image = Elf(self.root / 'out')
                self.run_cmd(['ld', *flags, '--section-start=.note.foo=' + address, obj, '-o', 'reference'])
                expected = Elf(self.root / 'reference').symbols()['_start'][0]
                self.assertEqual(image.symbols()['_start'][0], expected, (flags, address))
                self.assertEqual(image.sections['.note.foo'][3], int(address, 16))
                if flags in [[], ['-z', 'noseparate-code']]:
                    self.assertEqual(self.run_cmd([self.root / 'out'], ok=False).returncode, 42)

    def test_f1543_incremental_slot_relaxation(self):
        # 22 earlier calls delete 88 bytes; the source's padded slot stays fixed.
        src = self.obj('calls', '.option rvc\n.globl _start\n_start:\n.rept 22\ncall local\n.endr\ntail target\nlocal: ret\n.space 1000\n', 'riscv64-linux-gnu-as')
        target = self.obj('target', '.option rvc\n.globl target\n.space 116\ntarget: ret\n', 'riscv64-linux-gnu-as')
        for flavor in ['ld', 'ld.lld']:
            for flags in [[], ['--incremental'], ['--incremental', '--no-relax']]:
                self.link([src, target], flags, flavor)
                first = (self.root / 'out').read_bytes()
                if '--incremental' in flags and '--no-relax' not in flags:
                    image = Elf(self.root / 'out')
                    place = image.symbols()['_start'][0] + 22 * 4
                    insn = int.from_bytes(image.bytes_at(place, 4), 'little')
                    self.assertEqual(insn & 0x7f, 0x6f)
                    imm = ((insn >> 31) << 20 | ((insn >> 12) & 255) << 12 |
                           ((insn >> 20) & 1) << 11 | ((insn >> 21) & 1023) << 1)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    self.assertEqual(place + imm, image.symbols()['target'][0])
                for _ in range(2):
                    self.link([src, target], flags, flavor, cache=True)
                    self.assertEqual(first, (self.root / 'out').read_bytes())

if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
