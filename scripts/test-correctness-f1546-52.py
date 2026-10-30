#!/usr/bin/env python3
"""Real-object regressions for F1546--F1552; GNU ld is the layout oracle."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

parser = argparse.ArgumentParser()
parser.add_argument('--bald', type=Path, required=True)
args, rest = parser.parse_known_args()
BINARY = args.bald.resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = False
        for flavor in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld', 'i686-w64-mingw32-ld']:
            (self.root / flavor).symlink_to(BINARY)

    def run_cmd(self, *argv, ok=True):
        p = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': str(self.root / 'cache') if self.cache else '0'})
        if ok:
            self.assertEqual(p.returncode, 0, (argv, p.stderr))
        return p

    def obj(self, source, name='a', tool='as', triple='x86_64-w64-windows-gnu'):
        src = self.root / (name + '.s')
        src.write_text(source)
        out = self.root / (name + '.o')
        self.run_cmd(tool, *(['-triple=' + triple, '-filetype=obj'] if tool == 'llvm-mc' else []), src, '-o', out)
        return out

    def link(self, inputs, flags=(), flavor='ld', reference=False):
        out = self.root / ('ref' if reference else 'out')
        self.run_cmd(flavor if reference else self.root / flavor, *([] if reference else ['--no-fork']), *inputs, *flags, '-o', out)
        return out

    def test_f1546(self):
        obj = self.obj('.globl _start\n_start: ret\n')
        for flags in [[], ['-pie']]:
            for magic in ['-n', '-N']:
                out = self.link([obj], [*flags, magic, '-dynamic-linker', '/x'], 'ld.lld')
                elf = Elf(out)
                kinds = [s[0] for s in elf.segments]
                self.assertIn('.interp', elf.sections)
                self.assertEqual(3 in kinds, magic == '-N')
                self.assertEqual(6 in kinds, magic == '-N')
            self.link([obj], [*flags, '-z', 'norelro', '-dynamic-linker', '/x', '--oformat=binary'], 'ld.lld')

    def test_f1547(self):
        obj = self.obj('.globl _start\n.text\n_start: mov $1,%eax\n.data\n.quad _start\n')
        for fmt in ['binary', 'ihex', 'srec']:
            for flags in [['-Ttext-segment=0x400100'], ['-Ttext-segment=0x500000', '-z', 'max-page-size=0x200000'], ['-Ttext-segment=0x400100', '-z', 'noseparate-code']]:
                flags = [*flags, '--oformat=' + fmt]
                out = self.link([obj], flags).read_bytes()
                ref = self.link([obj], flags, reference=True).read_bytes()
                # S-records include the output filename in their S0 record.
                if fmt == 'srec':
                    out, ref = out.split(b'\n', 1)[1], ref.split(b'\n', 1)[1]
                self.assertEqual(out, ref, flags)

    def test_f1547_i386(self):
        src = self.root / 'i386.s'
        src.write_text('.globl _start\n_start: ret\n.data\n.long _start\n')
        obj = self.root / 'i386.o'
        self.run_cmd('as', '--32', src, '-o', obj)
        flags = ['-m', 'elf_i386', '-z', 'max-page-size=0x10000', '--oformat=ihex']
        out = self.link([obj], flags).read_bytes()
        ref = self.link([obj], flags, reference=True).read_bytes()
        self.assertEqual(out, ref)

    def test_f1548(self):
        obj = self.obj('.globl _start\n_start: mov x,%eax\n.data\nx: .long 1\n.section .init_array,"aw"\n.quad _start\n')
        for extra in [[], ['-z', 'norelro'], ['-z', 'max-page-size=0x200000']]:
            flags = ['-n', *extra]
            elf = Elf(self.link([obj], flags))
            ref = Elf(self.link([obj], flags, reference=True))
            for name in ['.init_array', '.data']:
                self.assertEqual(elf.sections[name][3], ref.sections[name][3], (name, extra))
            raw = self.link([obj], [*flags, '--oformat=binary']).read_bytes()
            expected = self.link([obj], [*flags, '--oformat=binary'], reference=True).read_bytes()
            self.assertEqual(raw, expected)

    def test_f1549(self):
        obj = self.obj('.text\n.globl _start\n_start: mov data1(%rip),%rdi\nmov $60,%eax\nsyscall\n.data\ndata1: .quad 7\n')
        p = self.run_cmd(self.root / 'ld', obj, '-Ttext=0x400000', '-Tdata=0x400100', '-o', 'out', ok=False)
        if p.returncode:
            self.assertIn(b'share', p.stderr)
        else:
            self.assertEqual(self.run_cmd(self.root / 'out', ok=False).returncode, 7)
        safe = self.obj('.globl _start\n_start: mov $7,%edi\nmov $60,%eax\nsyscall\n.section .more,"ax"\nret\n', 'safe')
        self.link([safe], ['-Ttext=0x400000', '--section-start=.more=0x400100'])
        self.assertEqual(self.run_cmd(self.root / 'out', ok=False).returncode, 7)

    def test_f1550(self):
        obj = self.obj('.globl _start\n_start: ret\n.section .comment,"MS",@progbits,1\n.asciz "input comment"\n')
        for kind in [[], ['-r'], ['-shared']]:
            plain = Elf(self.link([obj], kind))
            allocated = {n: (h[3], plain.section_bytes(h)) for n,h in plain.sections.items() if h[2] & 2 and h[1] != 8}
            for switches, enabled in [(['--enable-linker-version'], True), (['--enable-linker-version', '--disable-linker-version'], False), (['--disable-linker-version', '--enable-linker-version'], True)]:
                elf = Elf(self.link([obj], [*kind, *switches]))
                data = elf.section_bytes(elf.sections['.comment'])
                self.assertIn(b'input comment\0', data)
                self.assertEqual(data.count(b'bald '), int(enabled))
                self.assertEqual({n: (h[3], elf.section_bytes(h)) for n,h in elf.sections.items() if h[2] & 2 and h[1] != 8}, allocated)
        bare = self.obj('.globl _start\n_start: ret\n', 'bare')
        elf = Elf(self.link([bare], ['--enable-linker-version', '--defsym=answer=_start+1']))
        self.assertIn(b'bald ', elf.section_bytes(elf.sections['.comment']))
        symbols = elf.symbols()
        self.assertEqual(symbols['answer'][0], symbols['_start'][0] + 1)

    def test_f1551(self):
        for target in ['x86_64', 'i686']:
            obj = self.obj('.text\n.globl _start\n_start: ret\n', tool='llvm-mc', triple=target + '-w64-windows-gnu')
            for name in ['program', 'program.EXE', 'program.DlL', 'program.bin']:
                self.run_cmd(self.root / (target + '-w64-mingw32-ld'), obj, '-e', '_start', '--force-exe-suffix', '-o', name)
                expected = name if name.lower().endswith(('.exe', '.dll')) else name + '.exe'
                path = self.root / expected
                self.assertEqual(path.read_bytes()[:2], b'MZ')
                path.unlink()

    def test_f1552(self):
        live = self.obj('.text\n.globl _start\n_start: ret\n.section .debug_info,"",@progbits\n.ascii "LIVE"\n.section .comment,"",@progbits\n.ascii "live comment"\n', 'live')
        dead = self.obj('.section .text.dead,"ax"\n.globl dead\ndead: ret\n.section .debug_info,"",@progbits\n.ascii "DEAD"\n.section .comment,"",@progbits\n.ascii "dead comment"\n', 'dead')
        for flavor in ['ld', 'ld.lld']:
            elf = Elf(self.link([live, dead], ['--gc-sections'], flavor))
            debug = elf.section_bytes(elf.sections['.debug_info'])
            self.assertIn(b'LIVE', debug)
            self.assertEqual(b'DEAD' in debug, flavor == 'ld.lld')
            comment = elf.section_bytes(elf.sections['.comment'])
            self.assertEqual(b'dead comment' in comment, flavor == 'ld.lld')

    def test_f1552_dwarf(self):
        (self.root / 'main.c').write_text('int main(void) { return 0; }\n')
        (self.root / 'dead.c').write_text('int deadonly(int x) { return x*5; } int deadvar = 3;\n')
        for unwind in [[], ['-fno-asynchronous-unwind-tables']]:
            self.run_cmd('gcc', '-g', '-O1', '-ffunction-sections', '-fdata-sections', *unwind, '-c', 'main.c', 'dead.c')
            inputs = [self.root / 'main.o', self.root / 'dead.o']
            flags = ['--gc-sections', '-e', 'main']
            out = self.link(inputs, flags)
            actual = self.run_cmd('readelf', '--debug-dump=info', out).stdout.count(b'Compilation Unit @')
            ref = self.link(inputs, flags, reference=True)
            expected = self.run_cmd('readelf', '--debug-dump=info', ref).stdout.count(b'Compilation Unit @')
            self.assertEqual(actual, expected, unwind)
            self.assertEqual(expected, 1 if unwind else 2)

    def test_cached_layout_and_metadata(self):
        self.cache = True
        for _ in range(2):
            self.test_f1546()
            self.test_f1548()
            self.test_f1550()
            self.test_f1552()

if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
