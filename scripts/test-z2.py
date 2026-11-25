#!/usr/bin/env python3
"""Z2 regressions using GNU binutils 2.44 objects and ELF record inspection.

Usage: python3 scripts/test-z2.py LINKER [unittest filters]
Run scripts/reloc-grid/fetch-binutils.sh first. No target runtime is required.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()
WORK = Path(os.environ.get('RELOC_GRID_WORK', str(Path(tempfile.gettempdir()) / 'reloc-grid')))
TOOLS = Path(os.environ.get('RELOC_GRID_BINUTILS', str(WORK / 'binutils-2.44')))
RUSTUP = Path(os.environ.get('RUSTUP_HOME', str(Path.home() / '.rustup')))
LLD = Path(os.environ.get('RELOC_GRID_LLD',
    str(RUSTUP / 'toolchains/1.100.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld')))
TARGETS = {'s390x': ('s390x', 'elf64_s390', 'br %r14'),
           'sparc64': ('sparc64', 'elf64_sparc', 'retl\nnop'),
           'm68k': ('m68k', 'm68kelf', 'rts')}


class Z2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = [TOOLS / f'usr/bin/{triple}-linux-gnu-{tool}'
                    for triple, _, _ in TARGETS.values() for tool in ('as', 'ld', 'readelf')]
        if not LLD.exists() or any(not path.exists() for path in required):
            raise unittest.SkipTest('fetch the relocation-grid binutils and configure RELOC_GRID_LLD')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-z2-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = dict(os.environ, BALD_CACHE='0',
                        LD_LIBRARY_PATH=str(TOOLS / 'usr/lib/x86_64-linux-gnu'))
        for name in ('ld', 'ld.lld'):
            (self.root / name).symlink_to(BINARY)
        self.serial = 0

    def tool(self, args, ok=True):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if ok:
            self.assertEqual(result.returncode, 0, f'{args}\n{result.stderr}')
        return result

    def cross(self, arch, tool):
        return TOOLS / f'usr/bin/{TARGETS[arch][0]}-linux-gnu-{tool}'

    def obj(self, arch, source):
        self.serial += 1
        source += '\n.section .note.GNU-stack,"",@progbits\n'
        path = self.root / f'input{self.serial}.s'
        path.write_text(source)
        self.tool([self.cross(arch, 'as'), *(['-m68020'] if arch == 'm68k' else []),
                   path, '-o', path.with_suffix('.o')])
        return path.with_suffix('.o')

    def link(self, arch, mode, *args, ok=True):
        self.serial += 1
        out = self.root / f'out{self.serial}'
        linker = ([self.cross(arch, 'ld')] if mode == 'gnu' else
                  [LLD, '-flavor', 'gnu'] if mode == 'lld' else
                  [self.root / mode, '--personality=' + ('gnu' if mode == 'ld' else 'lld')])
        result = self.tool([*linker, '-m', TARGETS[arch][1], *args, '-o', out], ok)
        return out if ok else result

    def read(self, arch, out, *flags):
        return self.tool([self.cross(arch, 'readelf'), '-W', *flags, out]).stdout

    def symbol_value(self, arch, out, name):
        for line in self.read(arch, out, '-s').splitlines():
            fields = line.split()
            if len(fields) >= 8 and fields[-1] == name:
                return int(fields[1], 16)
        self.fail(f'{name} missing from {out}')

    def start(self, arch):
        return '.text\n.globl _start\n_start: ' + TARGETS[arch][2] + '\n'

    def dso(self, arch, protected=False, tls=False, function=False):
        source = ('.section .tdata,"awT",@progbits\n' if tls else
                  '.text\n' if function else '.data\n')
        source += '.globl v\n' + ('.protected v\n' if protected else '')
        source += f'.type v,@{"tls_object" if tls else "function" if function else "object"}\n'
        source += '.size v,8\nv: ' + (TARGETS[arch][2] if function else '.long 7,0') + '\n'
        return self.link(arch, 'gnu', '-shared', self.obj(arch, source))

    def test_gnu_bitfield_range(self):
        for arch, reloc, width in [('s390x', 'R_390_8', 8), ('s390x', 'R_390_16', 16), ('s390x', 'R_390_32', 32)]:
            for value in (-(1 << width), -(1 << (width - 1)) - 1, (1 << width) - 1,
                          -(1 << width) - 1, 1 << width):
                with self.subTest(arch=arch, reloc=reloc, value=value):
                    obj = self.obj(arch, self.start(arch) +
                                   f'.data\n.reloc ., {reloc}, zero{value:+d}\n.space {width // 8}\n')
                    zero = self.obj(arch, '.globl zero\nzero=0\n')
                    results = [self.link(arch, mode, '-static', obj, zero, ok=False)
                               for mode in ('gnu', 'ld')]
                    self.assertEqual(results[0].returncode == 0, results[1].returncode == 0,
                                     results[1].stderr)
                    results = [self.link(arch, mode, '-static', obj, zero, ok=False)
                               for mode in ('lld', 'ld.lld')]
                    self.assertEqual(results[0].returncode == 0, results[1].returncode == 0,
                                     results[0].stderr + results[1].stderr)

    def test_narrow_fields_keep_sentinels_through_partial_links(self):
        for arch, reloc, width in [('s390x', 'R_390_8', 8), ('s390x', 'R_390_16', 16),
                                   ('sparc64', 'R_SPARC_8', 8), ('sparc64', 'R_SPARC_UA16', 16),
                                   ('m68k', 'R_68K_8', 8), ('m68k', 'R_68K_16', 16)]:
            for value in [-(1 << width), -1, (1 << width) - 1]:
                obj = self.obj(arch, self.start(arch) +
                    f'.section .field,"aw",@progbits\n.reloc ., {reloc}, zero{value:+d}\n.space {width // 8}\n'
                    '.section .sentinel,"aw",@progbits\n.byte 0x12,0x34,0x56,0x78\n')
                zero = self.obj(arch, '.globl zero\nzero=0\n')
                payloads = []
                for mode in ['gnu', 'ld']:
                    partial = self.link(arch, mode, '-r', obj)
                    for source in [obj, partial]:
                        out = self.link(arch, mode, '-static', source, zero)
                        dump = self.root / 'bytes'
                        self.tool([self.cross(arch, 'objcopy'), '--dump-section', '.field=' + str(dump), out])
                        data = dump.read_bytes()
                        self.assertEqual(len(data), width // 8)
                        self.tool([self.cross(arch, 'objcopy'), '--dump-section', '.sentinel=' + str(dump), out])
                        self.assertEqual(dump.read_bytes(), bytes.fromhex('12345678'))
                        payloads.append(data)
                self.assertTrue(all(data == payloads[0] for data in payloads), (arch, reloc, value))

    def test_sparc_nocopy_function_words(self):
        arch = 'sparc64'
        dso = self.dso(arch, protected=True, function=True)
        for pic in (False, True):
            for unaligned in (False, True):
                with self.subTest(pic=pic, unaligned=unaligned):
                    record = 'R_SPARC_UA64' if unaligned else 'R_SPARC_64'
                    obj = self.obj(arch, self.start(arch) +
                                   '.section .rodata,"a"\n.balign 8\n' +
                                   ('.byte 0\n' if unaligned else '') +
                                   '.globl w\nw:\n.reloc ., ' + record + ', v+7\n.xword 0\n')
                    flags = ['-pie' if pic else '-no-pie', '-z', 'nocopyreloc']
                    out = self.link(arch, 'ld', *flags, '-z', 'notext', obj, dso)
                    records = self.read(arch, out, '-r')
                    place = self.symbol_value(arch, out, 'w')
                    self.assertRegex(records, rf'(?m)^{place:016x}\s+.*{record}\s+.*\bv \+ 7$')
                    self.assertNotIn('JMP_SLOT', records)
                    self.assertNotIn('COPY', records)
                    self.assertEqual(self.symbol_value(arch, out, 'v'), 0)
                    self.assertIn('(TEXTREL)', self.read(arch, out, '-d'))
                    self.assertNotEqual(self.link(arch, 'ld', *flags, '-z', 'text',
                                                 obj, dso, ok=False).returncode, 0)
        # An instruction taking the protected address still needs a canonical
        # PLT address; allowing loader-filled words must not waive that refusal.
        direct = self.obj(arch, self.start(arch) +
                          'sethi %hi(v), %g1\n.section .rodata,"a"\n.xword v\n')
        refused = self.link(arch, 'ld', '-no-pie', '-z', 'nocopyreloc', '-z', 'notext',
                            direct, dso, ok=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('cannot preempt symbol `v', refused.stderr)

        # Ordinary functions retain GNU's canonical address, even though an
        # otherwise identical protected word is left for the loader above.
        plain_dso = self.dso(arch, function=True)
        for unaligned in (False, True):
            for mode in ('gnu', 'ld'):
                with self.subTest(unprotected=True, unaligned=unaligned, mode=mode):
                    record = 'R_SPARC_UA64' if unaligned else 'R_SPARC_64'
                    obj = self.obj(arch, self.start(arch) +
                                   '.section .rodata,"a"\n.balign 8\n' +
                                   ('.byte 0\n' if unaligned else '') +
                                   '.globl w\nw:\n.reloc ., ' + record + ', v+7\n.xword 0\n')
                    out = self.link(arch, mode, '-no-pie', '-z', 'nocopyreloc',
                                    '-z', 'notext', obj, plain_dso)
                    records = self.read(arch, out, '-r')
                    self.assertRegex(records, r'R_SPARC_JMP_SLOT.*\bv \+ 0')
                    self.assertNotRegex(records, r'R_SPARC_(?:UA)?64.*\bv\b')
                    canonical = self.symbol_value(arch, out, 'v')
                    self.assertNotEqual(canonical, 0)
                    self.assertNotIn('(TEXTREL)', self.read(arch, out, '-d'))
                    dump = self.root / 'plain-function-word'
                    self.tool([self.cross(arch, 'objcopy'), '--dump-section',
                               '.rodata=' + str(dump), out])
                    field = dump.read_bytes()[int(unaligned):]
                    self.assertEqual(len(field), 8)
                    self.assertEqual(int.from_bytes(field, 'big'), canonical + 7)


if __name__ == '__main__':
    unittest.main()
