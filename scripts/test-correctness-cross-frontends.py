#!/usr/bin/env python3
"""F367/368/369/382/384/388/394/396 complete-link frontend regressions."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

from correctness_elf_support import Elf
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
GNU_PE = os.environ.get("BALD_REFERENCE_PE_GNU", "x86_64-w64-mingw32-ld")


class Frontends(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-cross-frontends-')
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        for flavor in ('ld', 'ld.lld', 'lld-link', 'x86_64-w64-mingw32-ld'):
            (self.work / flavor).symlink_to(BINARY)

    def run_tool(self, args, cache='off'):
        return subprocess.run(list(map(str, args)), cwd=self.work, capture_output=True,
                              timeout=60, env={**os.environ, 'BALD_CACHE': cache})

    def checked(self, args):
        result = self.run_tool(args)
        self.assertEqual(result.returncode, 0, (args, result.stderr))
        return result

    def pair(self, flavor, reference, args, decode=None):
        ref = self.run_tool([reference, *args, '-o', 'ref'] if flavor != 'lld-link'
                            else [reference, *args, '/out:ref'])
        for cache in ('off', 'cache', 'cache'):
            out = self.work / 'out'
            previous = out.read_bytes() if out.exists() else None
            command = [self.work / flavor, '--no-fork', '--threads=1', *args, '-o', 'out']
            if flavor == 'lld-link':
                command = [self.work / flavor, *args, '/out:out']
            result = self.run_tool(command, cache)
            self.assertEqual(result.returncode == 0, ref.returncode == 0,
                             (flavor, args, ref.stderr, result.stderr))
            if ref.returncode == 0 and decode:
                self.assertEqual(decode(out), decode(self.work / 'ref'), (flavor, args))
            elif ref.returncode != 0:
                # GNU may remove an output after failure, depending on how
                # early the error is found. Any surviving output is unchanged;
                # LLD always preserves its predecessor for these failures.
                if flavor not in ('ld', 'x86_64-w64-mingw32-ld') or out.exists():
                    self.assertEqual(out.read_bytes() if out.exists() else None, previous)
        return ref.returncode == 0

    def elf(self):
        (self.work / 'entry.s').write_text('.global _start,foo,absolute\n.text\n_start: ret\nfoo: .long 7\nabsolute = 0xabcd\n')
        self.checked(['as', 'entry.s', '-o', 'entry.o'])

    def pe(self, directives='', code=True, name='entry'):
        text = '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
        if code:
            text += '.globl foo,bar\nfoo: ret\nbar: ret\n.section .mydata,"dw"\n.long 7\n'
        if directives:
            text += '.section .drectve,"yn"\n.ascii " ' + directives + '"\n'
        (self.work / f'{name}.s').write_text(text)
        self.checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', f'{name}.s', '-o', f'{name}.o'])

    def test_Script_keywords_terminators_and_selectors(self):
        self.elf()
        (self.work / 'child').write_text('')
        for flavor, reference in [('ld', 'ld'), ('ld.lld', reference_lld('ld.lld'))]:
            for prefix in ['ASSERT(1, "ok")', 'ENTRY(_start)', 'INCLUDE child']:
                for suffix in ['', ';']:
                    (self.work / 's.ld').write_text(f'SECTIONS {{ {prefix}{suffix} .text : {{ *(.text) }} }}')
                    self.pair(flavor, reference, ['-T', 's.ld', 'entry.o'])
            for body in ['ASSERT(1, "ok") BYTE(1)', 'ASSERT(1, "ok"); BYTE(1)',
                         'KEEP(*)', 'KEEP(entry.o)', 'SORT(*)', 'SORT(entry.o)(.text)']:
                (self.work / 's.ld').write_text(f'SECTIONS {{ .text : {{ {body} }} }}')
                self.pair(flavor, reference, ['-T', 's.ld', 'entry.o'])
            for phdr in ['PT_GNU_SFRAME', '0x6474e554']:
                (self.work / 's.ld').write_text(f'PHDRS {{ p {phdr}; }} SECTIONS {{ .text : {{ *(.text) }} :p }}')
                self.pair(flavor, reference, ['-T', 's.ld', 'entry.o'])
            (self.work / 's.ld').write_text('SECTIONS { .text : { *(.text) } x = sizeof_headers; }')
            self.pair(flavor, reference, ['-T', 's.ld', 'entry.o'])
            self.pair(flavor, reference, ['--defsym=sizeof_headers=0x2000', '-T', 's.ld', 'entry.o'], lambda p: Elf(p).symbols()['x'][0])

    def test_Script_legacy_commands_and_symbolsrec_effect(self):
        self.elf()
        for command in ['OUTPUT_FORMAT(default)', 'HLL()', 'HLL(foo,bar)', 'SYSLIB()', 'FLOAT', 'NOFLOAT', 'MAP(map.txt)']:
            (self.work / 's.ld').write_text(command + ' SECTIONS { .text : { *(.text) } }')
            self.pair('ld', 'ld', ['-T', 's.ld', 'entry.o'], lambda p: Elf(p).section_bytes(Elf(p).sections['.text']))
            self.pair('ld.lld', reference_lld('ld.lld'), ['-T', 's.ld', 'entry.o'])
        def records(path):
            data = path.read_bytes()
            self.assertTrue(data.startswith(b'$$ '))
            symbols = {name: int(value, 16) for name, value in re.findall(rb'^  (\S+) \$([a-f0-9]+)\r?$', data, re.M)}
            payload = [line for line in data.splitlines() if line.startswith((b'S1', b'S2', b'S3'))]
            return {name: symbols[name] for name in (b'_start', b'foo', b'absolute')}, payload
        (self.work / 's.ld').write_text('OUTPUT_FORMAT(symbolsrec) SECTIONS { . = 0x10000; .text : { *(.text) } }')
        self.pair('ld', 'ld', ['-T', 's.ld', 'entry.o'], records)

    @staticmethod
    def pe_headers(path):
        data = path.read_bytes(); nt = struct.unpack_from('<I', data, 60)[0]; optional = nt+24
        align = struct.unpack_from('<II', data, optional+32)
        sizes = struct.unpack_from('<4Q', data, optional+72)
        sections = {}; at = optional+struct.unpack_from('<H', data, nt+20)[0]
        for i in range(struct.unpack_from('<H', data, nt+6)[0]):
            row = at+i*40; name = data[row:row+8].rstrip(b'\0')
            virtual, rva, length, raw = struct.unpack_from('<4I', data, row+8)
            assert raw+length <= len(data)
            sections[name] = (virtual, rva, struct.unpack_from('<I', data, row+36)[0], data[raw:raw+virtual])
        return align, sizes, sections

    def exports(self, path):
        data = path.read_bytes(); nt = struct.unpack_from('<I', data, 60)[0]; optional = nt+24
        start = optional+struct.unpack_from('<H', data, nt+20)[0]
        rows = [struct.unpack_from('<4I', data, start+i*40+8) for i in range(struct.unpack_from('<H', data, nt+6)[0])]
        def offset(rva):
            for virtual, base, size, raw in rows:
                if base <= rva < base+size: return raw+rva-base
            raise AssertionError(f'unbacked RVA {rva:x}')
        directory = optional+(112 if struct.unpack_from('<H', data, optional)[0] == 0x20b else 96)
        export_rva, _ = struct.unpack_from('<II', data, directory)
        if not export_rva: return []
        header = struct.unpack_from('<IIHH7I', data, offset(export_rva))
        base, functions, names, eat, npt, ordinals = header[5:]
        named = {}
        for i in range(names):
            rva = struct.unpack_from('<I', data, offset(npt)+i*4)[0]
            at = offset(rva); name = data[at:data.index(0, at)]
            ordinal = struct.unpack_from('<H', data, offset(ordinals)+i*2)[0]
            named[ordinal] = name
        return [(base+i, named.get(i, b'')) for i in range(functions) if struct.unpack_from('<I', data, offset(eat)+i*4)[0]]

    def test_Pe_gnu_directive_exports_use_def_grammar_and_extract_members(self):
        for directive in ['-export:foo @3 NONAME', '-export:foo,@3', '-export:foo==bar', '-export:foo,NONAME,@3', '-export:foo @3 @4', '-export:foo @3 NONAME @4', '-export:foo @0', '-export:foo @65536']:
            self.pe(directive)
            self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['--shared', '--entry=mainCRTStartup', '--exclude-all-symbols', 'entry.o'], self.exports)
        self.pe('-export:foo==listed', False)
        (self.work / 'member.s').write_text('.text\n.globl foo\nfoo: ret\n')
        self.checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', 'member.s', '-o', 'member.o'])
        self.checked(['llvm-ar', 'rcs', 'libfoo.a', 'member.o'])
        self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['--shared', '--entry=mainCRTStartup', '--exclude-all-symbols', 'entry.o', 'libfoo.a'], self.exports)
        self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['--shared', '--entry=mainCRTStartup', '--exclude-all-symbols', '--undefined=foo', 'entry.o', 'libfoo.a'], self.exports)

    def test_Pe_gnu_directive_sizes_and_attributes_override_definitions(self):
        for directive in ['-stack 0x300000,0x5000', '-heap 7340032', '-stack 0x300000,0x5000 -stack 0x400000', '-attr .mydata READ', '-stack:0x300000,0x5000 ', '-stack\t0x300000 ', '-stack -1 ']:
            self.pe(directive)
            (self.work / 'module.def').write_text('STACKSIZE 0x800000,0x7000\nHEAPSIZE 0x900000,0x6000\n')
            self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['--entry=mainCRTStartup', '--stack=0x200000,0x1000', 'entry.o', 'module.def'], lambda p: (self.pe_headers(p)[1], self.pe_headers(p)[2][b'.mydata'][2]))

    def test_Pe_llvm_mingw_uses_llvm_directives_and_export_roots(self):
        for directive in ['-export:foo @3 NONAME', '-export:foo,@3', '-export:foo==bar']:
            self.pe(directive)
            self.pair('ld.lld', reference_lld('ld.lld'), ['-m', 'i386pep', '--shared', '--entry=mainCRTStartup', '--exclude-all-symbols', 'entry.o'], self.exports)
        self.pe('-export:foo', False)
        (self.work / 'member.s').write_text('.text\n.globl foo\nfoo: ret\n')
        self.checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', 'member.s', '-o', 'member.o'])
        self.checked(['llvm-ar', 'rcs', 'libfoo.a', 'member.o'])
        self.pair('ld.lld', reference_lld('ld.lld'), ['-m', 'i386pep', '--shared', '--entry=mainCRTStartup', '--exclude-all-symbols', 'entry.o', 'libfoo.a'], self.exports)

    def test_Pe32_gnu_directive_sizes_preserve_c_int_bit_patterns(self):
        def sizes(path):
            data = path.read_bytes()
            pe = struct.unpack_from('<I', data, 60)[0]
            return struct.unpack_from('<4I', data, pe+24+72)
        for directive in ['-stack -1', '-heap -1', '-stack 0x80000000', '-heap 0x80000000', '-stack 0x100000000', '-stack 0xffffffff,0x80000000']:
            (self.work / 'small.s').write_text('.text\n.globl _mainCRTStartup\n_mainCRTStartup: ret\n.section .drectve,"yn"\n.asciz " ' + directive + ' "\n')
            self.checked(['clang', '--target=i686-w64-windows-gnu', '-c', 'small.s', '-o', 'small.o'])
            self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['-m', 'i386pe', '--entry=_mainCRTStartup', 'small.o'], sizes)

    def test_Pe_export_validation_and_independent_alignment(self):
        self.pe()
        common = ['/entry:mainCRTStartup', '/nodefaultlib', '/dll', 'entry.o']
        for value in ['foo,NONAME,@3', 'foo,==bar', 'foo,@3,NONAME']:
            self.pair('lld-link', reference_lld('lld-link'), [*common, '/export:'+value], self.exports)
        for file, section in [(0x2000, 0x1000), (0x200, 0x10), (0x10, 0x1000), (0x20000, 0x1000)]:
            self.pair('lld-link', reference_lld('lld-link'), [*common, f'/filealign:{file}', f'/align:{section}'], lambda p: self.pe_headers(p)[0])
            self.pair('x86_64-w64-mingw32-ld', GNU_PE, ['--entry=mainCRTStartup', 'entry.o', f'--file-alignment={file}', f'--section-alignment={section}'], lambda p: self.pe_headers(p)[0])


if __name__ == '__main__':
    unittest.main()
