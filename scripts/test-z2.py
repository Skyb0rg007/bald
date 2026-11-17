#!/usr/bin/env python3
"""Z2 regressions using GNU binutils 2.44 objects and ELF record inspection.

Usage: python3 scripts/test-z2.py LINKER [unittest filters]
Run scripts/reloc-grid/fetch-binutils.sh first. No target runtime is required.
"""
import os
from pathlib import Path
import re
import shutil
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
SPARC_SYSROOT = Path(os.environ.get('RELOC_GRID_SYSROOT_SPARC64',
    '/usr/sparc64-linux-gnu' if Path('/usr/sparc64-linux-gnu/lib/libc.so.6').exists()
    else str(WORK / 'sysroots/usr/sparc64-linux-gnu')))
TARGETS = {'s390x': ('s390x', 'elf64_s390', 'br %r14'),
           'sparc64': ('sparc64', 'elf64_sparc', 'retl\nnop'),
           'ppc32': ('powerpc', 'elf32ppclinux', 'blr'),
           'm68k': ('m68k', 'm68kelf', 'rts'),
           'sh4': ('sh4', 'shlelf_linux', 'rts\nnop')}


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

    def field_word(self, arch, out, section):
        dump = self.root / 'field-bytes'
        self.tool([self.cross(arch, 'objcopy'), '--dump-section', section + '=' + str(dump), out])
        data = dump.read_bytes()
        self.assertEqual(len(data), 4 if arch == 'ppc32' else 8)
        return int.from_bytes(data, 'big')

    def start(self, arch):
        return '.text\n.globl _start\n_start: ' + TARGETS[arch][2] + '\n'

    def dso(self, arch, protected=False, tls=False, function=False):
        source = ('.section .tdata,"awT",@progbits\n' if tls else
                  '.text\n' if function else '.data\n')
        source += '.globl v\n' + ('.protected v\n' if protected else '')
        source += f'.type v,@{"tls_object" if tls else "function" if function else "object"}\n'
        source += '.size v,8\nv: ' + (TARGETS[arch][2] if function else '.long 7,0') + '\n'
        return self.link(arch, 'gnu', '-shared', self.obj(arch, source))

    def test_narrow_loader_bound(self):
        cases = [('s390x', '.short w', 'R_390_16'),
                 ('ppc32', 'lis 3,w@ha\naddi 3,3,w@l', 'R_PPC_ADDR16_HA'),
                 ('sparc64', 'sethi %hi(w),%o0\nor %o0,%lo(w),%o0', 'R_SPARC_HI22'),
                 ('m68k', '.short w', 'R_68K_16')]
        for arch, field, record in cases:
            for shared in (False, True):
                with self.subTest(arch=arch, shared=shared):
                    obj = self.obj(arch, self.start(arch) + '.data\n' + field + '\n' +
                                   ('.globl w\nw=0x1234\n' if shared else '.weak w\n'))
                    dso = self.dso(arch)
                    flags = ['-shared' if shared else '-pie', '-z', 'notext', obj, dso]
                    if arch != 'm68k':
                        for mode in ('lld', 'ld.lld'):
                            self.assertNotEqual(self.link(arch, mode, *flags, ok=False).returncode, 0)
                    if arch == 'm68k' or arch == 'sparc64' and shared:
                        for mode in ('gnu', 'ld'):
                            out = self.link(arch, mode, *flags)
                            self.assertIn(record, self.read(arch, out, '-r'))

    def test_gnu_bitfield_range(self):
        for arch, reloc, width in [('s390x', 'R_390_8', 8), ('s390x', 'R_390_16', 16), ('s390x', 'R_390_32', 32),
                                   ('sparc64', 'R_SPARC_8', 8), ('sparc64', 'R_SPARC_16', 16),
                                   ('sparc64', 'R_SPARC_UA16', 16), ('sparc64', 'R_SPARC_32', 32),
                                   ('sparc64', 'R_SPARC_UA32', 32), ('m68k', 'R_68K_8', 8),
                                   ('m68k', 'R_68K_16', 16)]:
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
                    if arch != 'm68k':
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

    def test_notext_words(self):
        for arch, field, record in [('s390x', '.quad v', 'R_390_64'),
                                    ('sparc64', '.xword v', 'R_SPARC_64'),
                                    ('ppc32', '.long v', 'R_PPC_ADDR32')]:
            for function in (False, True):
                for pic in (False, True):
                    with self.subTest(arch=arch, function=function, pic=pic):
                        obj = self.obj(arch, self.start(arch) + '.section .rodata,"a"\n' + field)
                        dso = self.dso(arch, protected=True, function=function)
                        for mode in ('gnu', 'ld', 'lld', 'ld.lld'):
                            if arch == 'sparc64' and mode == 'lld':
                                continue  # LLD 23 has no SPARC dynamic linker support.
                            symbolic = ['-z', 'nocopyreloc'] if arch == 'sparc64' and mode == 'ld' and not pic else []
                            result = self.link(arch, mode, '-pie' if pic else '-no-pie',
                                               '-z', 'notext', *symbolic, obj, dso, ok=False)
                            if not pic and mode == 'gnu' and arch == 'sparc64':
                                continue  # The upstream GNU canonical-address policy differs here.
                            self.assertEqual(result.returncode, 0, result.stderr)
                            out = self.root / f'out{self.serial}'
                            records = self.read(arch, out, '-r')
                            if mode == 'gnu' and not pic and (arch == 's390x' or arch == 'ppc32' and function):
                                # Upstream GNU permits split protected addresses;
                                # Bald keeps a symbolic reference instead.

                                self.assertIn('JMP_SLOT' if function else 'COPY', records)
                                self.assertNotIn(record, records)
                                self.assertEqual(self.field_word(arch, out, '.rodata'),
                                                 self.symbol_value(arch, out, 'v'))
                            else:
                                self.assertIn(record, records)
                                self.assertNotIn('COPY', records)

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

    def test_s390x_nopie_pc64(self):
        arch = 's390x'
        for function in (False, True, None):
            with self.subTest(function=function):
                dso = self.dso(arch, function=bool(function))
                obj = self.obj(arch, self.start(arch) + '.data\nw: .quad v-.+8\n' +
                               ('.weak v\n' if function is None else ''))
                if function is None:
                    dso = self.dso(arch, tls=True)  # use another name below instead
                    obj = self.obj(arch, self.start(arch) + '.data\nw: .quad missing-.+8\n.weak missing\n')
                for mode in ('gnu', 'ld', 'lld', 'ld.lld'):
                    out = self.link(arch, mode, '-no-pie', obj, dso)
                    records = self.read(arch, out, '-r')
                    word = self.field_word(arch, out, '.data')
                    if 'R_390_PC64' in records:
                        # RELA's loader uses its explicit addend, not this field.
                        self.assertRegex(records, r'R_390_PC64.*\bv \+ 8')
                        self.assertEqual(word, 0)
                    else:
                        value = 0 if function is None else self.symbol_value(arch, out, 'v')
                        place = self.symbol_value(arch, out, 'w')
                        self.assertEqual(word, (value + 8 - place) & ((1 << 64) - 1))
                        if function is not None:
                            self.assertIn('JMP_SLOT' if function else 'COPY', records)
                    if mode in ('gnu', 'ld') and function is False:
                        self.assertIn('R_390_PC64', records)

    def test_s390x_protected_plt(self):
        obj = self.obj('s390x', '.text\n.globl _start\n_start: larl %r1,v@PLT\nbr %r14\n')
        dso = self.dso('s390x', protected=True, function=True)
        for mode in ('gnu', 'lld', 'ld', 'ld.lld'):
            out = self.link('s390x', mode, '-no-pie', obj, dso)
            self.assertIn('JMP_SLOT', self.read('s390x', out, '-r'))

    def test_pc32_undefined_weak(self):
        for arch, reloc in [('ppc32', 'R_PPC_REL32'), ('m68k', 'R_68K_PC32'), ('sh4', 'R_SH_REL32')]:
            with self.subTest(arch=arch):
                addend = 0 if arch == 'sh4' else 8
                obj = self.obj(arch, self.start(arch) + f'.data\n.reloc ., {reloc}, w+{addend}\n.long 0\n.weak w\n')
                dso = self.dso(arch)
                for mode in ('gnu', 'ld'):
                    out = self.link(arch, mode, '-pie', obj, dso)
                    self.assertRegex(self.read(arch, out, '-r'), reloc + rf'.*w \+ {addend}')

    def test_ldo_other_module(self):
        for arch, reloc in [('m68k', 'R_68K_TLS_LDO32'), ('sh4', 'R_SH_TLS_LDO_32')]:
            with self.subTest(arch=arch):
                obj = self.obj(arch, self.start(arch) + f'.data\n.reloc ., {reloc}, v\n.long 0\n.type v,@tls_object\n')
                dso = self.dso(arch, tls=True)
                for mode in ('gnu', 'ld', 'ld.lld'):
                    self.assertNotEqual(self.link(arch, mode, obj, dso, ok=False).returncode, 0)

    def test_ppc32_dynamic_tls(self):
        for reloc in ('R_PPC_TPREL32', 'R_PPC_DTPREL32'):
            for shared, hidden in ((False, False), (True, False), (True, True)):
                with self.subTest(reloc=reloc, shared=shared, hidden=hidden):
                    definition = self.obj('ppc32', '.section .tdata,"awT",@progbits\n.globl v\n' +
                                          ('.hidden v\n' if hidden else '') + '.type v,@tls_object\nv:.long 7\n')
                    obj = self.obj('ppc32', self.start('ppc32') + f'.data\n.reloc ., {reloc}, v+4\n.long 0\n.type v,@tls_object\n')
                    library = definition if shared else self.link('ppc32', 'gnu', '-shared', definition)
                    for mode in ('gnu', 'ld'):
                        out = self.link('ppc32', mode, '-shared' if shared else '-no-pie', obj, library)
                        records = self.read('ppc32', out, '-r')
                        if reloc == 'R_PPC_DTPREL32' and hidden:
                            self.assertNotRegex(records, reloc + r'.*\bv\b')
                        else:
                            self.assertIn(reloc, records)

    def test_sparc_dtpoff_allocated(self):
        for width in (32, 64):
            with self.subTest(width=width):
                obj = self.obj('sparc64', self.start('sparc64') +
                               f'.data\n.reloc .,R_SPARC_TLS_DTPOFF{width},t+4\n.space {width // 8}\n'
                               '.section .tdata,"awT",@progbits\n.type t,@tls_object\nt:.word 7\n')
                for mode in ('gnu', 'ld', 'ld.lld'):
                    self.link('sparc64', mode, '-static', obj)

    def test_sparc_register_dso_reference(self):
        obj = self.obj('sparc64', self.start('sparc64'))
        library = self.obj('sparc64', '.register %g7,__thread_self\n.text\nnop\n')
        dso = self.link('sparc64', 'gnu', '-shared', library)
        for mode in ('gnu', 'ld', 'ld.lld'):
            self.link('sparc64', mode, obj, dso)

    def test_sparc_register_metadata(self):
        obj = self.obj('sparc64', '.register %g2,#scratch\n.register %g3,#scratch\n'
                       '.register %g6,#scratch\n.register %g7,__thread_self\n.text\n.globl f\nf:retl\nnop\n')
        duplicate = self.obj('sparc64', '.register %g2,#scratch\n.register %g7,__thread_self\n')
        for mode in ('gnu', 'ld', 'ld.lld'):
            for hash_style in ('both', 'gnu', 'sysv'):
                with self.subTest(mode=mode, hash=hash_style):
                    out = self.link('sparc64', mode, '-shared', '--hash-style='+hash_style, '-s', obj, duplicate)
                    symbols = self.read('sparc64', out, '--dyn-syms')
                    registers = re.findall(r'\d+:\s+([0-9a-f]+)\s+\d+\s+REGISTER', symbols)
                    self.assertEqual(sorted(int(v, 16) for v in registers), [2, 3, 6, 7], symbols)
                    self.assertEqual(self.read('sparc64', out, '-d').count('(SPARC_REGISTER)'), 4)
                    caller = self.obj('sparc64', self.start('sparc64'))
                    self.link('sparc64', 'gnu', caller, out)

    def sparc_runtime(self):
        libc = SPARC_SYSROOT / 'lib/libc.so.6'
        for relative in ('lib64/ld-linux.so.2', 'lib/ld-linux.so.2'):
            loader = SPARC_SYSROOT / relative
            if libc.is_file() and loader.is_file():
                return libc, loader, '/' + relative
        self.skipTest('SPARC glibc sysroot with its real dynamic loader unavailable')

    def test_sparc_ifunc_word_addend(self):
        libc, loader, interpreter = self.sparc_runtime()
        library = self.obj('sparc64', '.text\n.balign 4\n.globl v\n.type v,@gnu_indirect_function\n'
                           'v: rd %pc,%g5\nsethi %pc22(impl+4),%g1\nor %g1,%pc10(impl+8),%g1\n'
                           'retl\nadd %g5,%g1,%o0\nimpl:retl\nmov 42,%o0\n')
        dso = self.root / 'libv.so'
        shutil.copyfile(self.link('sparc64', 'gnu', '-shared', '-soname', 'libv.so', library), dso)
        obj = self.obj('sparc64', '.register %g7,__thread_self\n.text\n.balign 4\n.globl _start\n'
                       '_start:save %sp,-192,%sp\nsethi %hi(w),%o0\nor %o0,%lo(w),%o0\n'
                       'ldx [%o0],%o0\nsub %o0,8,%o0\ncall %o0\nnop\nmov 188,%g1\nta 0x6d\n'
                       '.data\n.balign 8\nw:.xword v+8\n')
        sysroot = SPARC_SYSROOT
        for nocopy in (False, True):
            for mode in ('gnu', 'ld', 'ld.lld'):
                with self.subTest(mode=mode, nocopy=nocopy):
                    out = self.link('sparc64', mode, '-no-pie',
                                    *(['-z', 'nocopyreloc'] if nocopy else []),
                                    '--dynamic-linker', interpreter,
                                    '-rpath', self.root, obj, dso, libc,
                                    loader)
                    records = self.read('sparc64', out, '-r')
                    self.assertIn('R_SPARC_JMP_SLOT', records)
                    self.assertNotRegex(records, r'R_SPARC_64.*v \+ 8')
                    qemu = shutil.which('qemu-sparc64-static') or shutil.which('qemu-sparc64')
                    if qemu:
                        result = self.tool([qemu, '-L', sysroot, out], ok=False)
                        self.assertEqual(result.returncode, 42, result.stderr)

    def test_sparc_instruction_fields_keep_opcodes_when_loader_bound(self):
        libc, loader, interpreter = self.sparc_runtime()
        library = self.obj('sparc64', '.register %g7,__thread_self\n.text\n.globl f\n.type f,@function\n'
                           'f:sethi %hi(value),%o0\nretl\nor %o0,%lo(value),%o0\n.globl value\nvalue=0x1234\n')
        caller = self.obj('sparc64', '.register %g7,__thread_self\n.text\n.globl _start\n'
                          '_start:save %sp,-192,%sp\ncall f\nnop\nmov 188,%g1\nta 0x6d\n'
                          '.globl value\nvalue=0x2345\n')
        sysroot = SPARC_SYSROOT
        for mode in ('gnu', 'ld'):
            with self.subTest(mode=mode):
                dso = self.root / 'libfields.so'
                shutil.copyfile(self.link('sparc64', mode, '-shared', '-z', 'notext',
                                          '-soname', dso.name, library), dso)
                self.assertIn('R_SPARC_HI22', self.read('sparc64', dso, '-r'))
                out = self.link('sparc64', 'gnu', '-no-pie', '--export-dynamic',
                                '--dynamic-linker', interpreter, '-rpath', self.root,
                                caller, dso, libc, loader)
                qemu = shutil.which('qemu-sparc64-static') or shutil.which('qemu-sparc64')
                if qemu:
                    result = self.tool([qemu, '-L', sysroot, out], ok=False)
                    self.assertEqual(result.returncode, 0x45, result.stderr)


if __name__ == '__main__':
    unittest.main()
