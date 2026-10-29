#!/usr/bin/env python3
"""F1302: GNU PE64 command absolutes retain all 64 bits outside COFF records."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import shutil
import subprocess
import sys
from correctness_completion_support import Audit
from correctness_pe_image import Pe
from reference_lld import reference_lld

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binaries', type=Path, required=True)
parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
parser.add_argument('--reference-only', action='store_true')
options, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
HARNESS_BYTES = Path(__file__).read_bytes()
HARNESS_SHA256 = hashlib.sha256(HARNESS_BYTES).hexdigest()


def coff_symbols(image):
    data = image.read_bytes()
    nt = struct.unpack_from('<I', data, 60)[0]
    at, count = struct.unpack_from('<II', data, nt + 12)
    strings = at + count * 18
    result = {}
    index = 0
    while index < count:
        record = data[at + index * 18:at + (index + 1) * 18]
        if record[:4] == bytes(4):
            start = strings + struct.unpack_from('<I', record, 4)[0]
            name = data[start:].split(b'\0', 1)[0].decode()
        else:
            name = record[:8].split(b'\0', 1)[0].decode()
        result[name] = struct.unpack_from('<Ih', record, 8)
        index += 1 + record[17]
    return result


class PE(Audit):
    binary = options.binaries.resolve() / ('bald-pe' if options.frontend == 'native' else 'bald')

    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        if os.environ.get('BALD_COMPLETION_FIXTURES'):
            destination = Path(os.environ['BALD_COMPLETION_FIXTURES']) / self._testMethodName
            destination.parent.mkdir(parents=True, exist_ok=True)
            (destination.parent / 'harness.py').write_bytes(HARNESS_BYTES)
            self.addCleanup(lambda: shutil.copytree(self.root, destination, symlinks=True))

    def image(self, objects, definitions=(), flags=(), reference=False, output='out.exe', warm=False, flavor='ld', wide=True):
        driver = ('x86_64-w64-mingw32-ld' if wide else 'i686-w64-mingw32-ld') if reference and flavor == 'ld' else reference_lld(flavor) if reference else self.root / flavor
        if flavor == 'lld-link':
            command = [driver, '/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0', *objects, *flags, '/out:' + str(self.root / output)]
        else:
            command = [driver, '-m', 'i386pep' if wide else 'i386pe', '--entry=entry', '--subsystem=console', '--no-insert-timestamp', *objects,
                       *['--defsym=' + value for value in definitions], *flags, '-o', self.root / output]
        if not reference:
            command[1:1] = ['--no-fork', '--threads=1', *(['--incremental', '--stats'] if warm else [])]
        result = self.tool(command, cache=warm)
        destination = self.root / output
        if os.environ.get('BALD_COMPLETION_ROUTES'):
            with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'harness_sha256': HARNESS_SHA256, 'reference': reference, 'warm': warm,
                    'command': list(map(str, command)), 'status': result.returncode,
                    'stderr': result.stderr.decode(errors='replace'),
                    'sha256': hashlib.sha256(destination.read_bytes()).hexdigest() if result.returncode == 0 else None}) + '\n')
        return result, destination

    def good(self, *args, **kwargs):
        result, image = self.image(*args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return result, image

    def execute(self, image, status):
        result = subprocess.run(['wine', image], env=dict(os.environ, WINEDEBUG='-all', WINEDLLOVERRIDES='winedbg.exe=d'), capture_output=True, timeout=90)
        self.assertEqual(result.returncode, status, (result.stdout + result.stderr).decode(errors='replace')[-4000:])

    def references(self):
        return [True] if options.reference_only else [True, False]

    def test_F1302_full_unsigned_boundaries_and_signed_spelling(self):
        obj = self.obj('values', '.text\n.globl entry\nentry:mov $42,%eax;ret\nmovabs $target,%rax;ret\n.data\n.quad target,target+1,target-8\n', 'x86_64-pc-windows-msvc')
        values = [('0', 0), ('0x7fffffff', 0x7fffffff), ('0x80000000', 0x80000000), ('0xffffffff', 0xffffffff),
                  ('0x100000000', 1 << 32), ('0x140002000', 0x140002000), ('0x7fffffffffffffff', (1 << 63) - 1),
                  ('0x8000000000000000', 1 << 63), ('0xffffffff80000000', 0xffffffff80000000), ('0xffffffffffffffff', (1 << 64) - 1), ('-1', (1 << 64) - 1)]
        for spelling, value in values:
            for reference in self.references():
                with self.subTest(value=spelling, reference=reference):
                    result, image = self.good([obj], ['target=' + spelling], reference=reference)
                    pe = Pe(image)
                    data = pe.sections[b'.data'][1]
                    self.assertEqual([pe.integer(data + 8 * i) for i in range(3)], [value, (value + 1) % (1 << 64), (value - 8) % (1 << 64)])
                    code = bytes(pe.memory[pe.sections[b'.text'][1]:])
                    self.assertEqual(int.from_bytes(code[code.index(b'\x48\xb8') + 2:code.index(b'\x48\xb8') + 10], 'little'), value)
                    symbols = coff_symbols(image)
                    if value > 0xffffffff:
                        self.assertNotIn('target', symbols)
                        self.assertIn("stripping non-representable symbol 'target'", result.stderr.decode())
                    else:
                        self.assertEqual(symbols['target'], (value, -1))
                        self.assertNotIn(b'stripping non-representable', result.stderr)

    def test_F1302_real_high_address_call_movabs_and_pointer_runtime(self):
        source = '.text\n.globl entry\nentry:sub $40,%rsp;call far;add $40,%rsp;cmp $77,%eax;jne fail;movabs $far2,%rax;movabs $0x140003000,%rdx;cmp %rdx,%rax;jne fail;cmp ptr(%rip),%rax;jne fail;mov $42,%eax;ret\nfail:mov $99,%eax;ret\n.p2align 12,0x90\nfar_body:mov $77,%eax;ret\n.data\nptr:.quad far2\n'
        obj = self.obj('call', source, 'x86_64-pc-windows-msvc')
        for gc in [False, True]:
            for reference in self.references():
                with self.subTest(gc=gc, reference=reference):
                    result, image = self.good([obj], ['far=0x140002000', 'far2=0x140003000'],
                        ['--image-base=0x140000000', '--disable-dynamicbase', '--disable-reloc-section', *(['--gc-sections'] if gc else [])], reference)
                    self.assertEqual(result.stderr.decode().count('stripping non-representable symbol'), 2)
                    self.assertTrue({'far', 'far2'}.isdisjoint(coff_symbols(image)))
                    self.execute(image, 42)
        (self.root / 'address.c').write_text('extern char target; int entry(void){return (unsigned long long)&target==0x140003000ULL?42:99;}\n')
        for ir in [False, True]:
            self.checked(['clang', '--target=x86_64-w64-windows-gnu', '-O1', *(['-flto'] if ir else []), '-c', 'address.c', '-o', 'address.obj'])
            references = ([False] if not options.reference_only else []) if ir else self.references()
            for reference in references:
                with self.subTest(ir=ir, reference=reference):
                    _, image = self.good(['address.obj'], ['target=0x140003000'], reference=reference)
                    self.execute(image, 42)

        icf_entry = self.obj('icf-entry', '.text\n.globl entry\nentry:sub $40,%rsp;call f;movabs $a,%rcx;cmp %rcx,%rax;jne fail;call g;movabs $b,%rcx;cmp %rcx,%rax;jne fail;mov $42,%eax;add $40,%rsp;ret\nfail:mov $99,%eax;add $40,%rsp;ret\n', 'x86_64-pc-windows-msvc')
        bodies = [self.obj('icf-' + name, f'.section .rdata$anchor_{name},"dr",discard,anchor_{name}\n.globl anchor_{name}\nanchor_{name}:.quad 0\n.section .text$body,"xr",associative,anchor_{name}\n.globl {name}\n{name}:movabs ${target},%rax;ret\n', 'x86_64-pc-windows-msvc') for name, target in [('f', 'a'), ('g', 'b')]]
        for gc in [False, True]:
            for definitions, folds in [(['a=0x140002000', 'b=0x140002000'], True),
                    (['a=0x140002000', 'b=0x240002000'], False),
                    (['a=0x140002000', 'a=0x240002000', 'b=0x140002000'], False)]:
                for reference in self.references():
                    with self.subTest(icf=True, gc=gc, definitions=definitions, reference=reference):
                        flags = ['--undefined=anchor_f', '--undefined=anchor_g', *(['--gc-sections'] if gc else [])]
                        if not reference:
                            flags += ['--icf=all']
                        _, image = self.good([icf_entry, *bodies], definitions, flags, reference, warm=not reference)
                        if not reference:
                            symbols = coff_symbols(image)
                            self.assertEqual(symbols['f'] == symbols['g'], folds)
                        self.execute(image, 42)

    def test_F1302_repeated_numeric_values_and_absolute_alias(self):
        obj = self.obj('repeat', '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n.quad target\n', 'x86_64-pc-windows-msvc')
        for definitions, value in [(['target=0x140001000', 'target=0x240001000'], 0x240001000),
                                   (['target=0x140001000', 'target=7'], 7), (['target=7', 'target=0x140001000'], 0x140001000),
                                   (['source=0xffffffffffffffff', 'target=source'], (1 << 64) - 1)]:
            for reference in self.references():
                with self.subTest(definitions=definitions, reference=reference):
                    _, image = self.good([obj], definitions, reference=reference)
                    pe = Pe(image)
                    self.assertEqual(pe.integer(pe.sections[b'.data'][1]), value)
                    self.assertEqual('target' in coff_symbols(image), value <= 0xffffffff)

    def test_F1302_existing_absolute_and_section_definition_are_overridden(self):
        for definition in ['.globl target\n.set target,7\n', '.data\n.globl target\ntarget:.quad 7\n']:
            source = '.text\n.globl entry\nentry:movabs $target,%rax;ret\n.data\n.quad target\n'
            obj = self.obj('override', source, 'x86_64-pc-windows-msvc')
            definition_obj = self.obj('definition', definition, 'x86_64-pc-windows-msvc')
            for reference in self.references():
                with self.subTest(definition=definition, reference=reference):
                    _, image = self.good([obj, definition_obj], ['target=0xffffffffffffffff'], reference=reference)
                    pe = Pe(image)
                    self.assertEqual(pe.integer(pe.sections[b'.data'][1]), (1 << 64) - 1)
                    self.assertNotIn('target', coff_symbols(image))

    def test_F1302_narrow_overflow_and_sign_extended_absolute(self):
        for directive, value, accepted, expected in [('.long', '0x100000000', False, None), ('.long', '0xffffffffffffffff', True, 0xffffffff),
                ('.long', '0xffffffff80000000', True, 0x80000000), ('.rva', '0x140002000', True, 0x2000),
                ('.rva', '0xffffffffffffffff', False, None)]:
            obj = self.obj('narrow', '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n' + directive + ' target\n', 'x86_64-pc-windows-msvc')
            for reference in self.references():
                with self.subTest(directive=directive, value=value, reference=reference):
                    result, image = self.image([obj], ['target=' + value], reference=reference)
                    self.assertEqual(result.returncode == 0, accepted, result.stderr.decode())
                    if accepted:
                        pe = Pe(image)
                        self.assertEqual(pe.integer(pe.sections[b'.data'][1], 4), expected)

    def test_F1302_warning_filters_and_max_is_not_a_missing_symbol(self):
        obj = self.obj('filtered', '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n.quad target\n', 'x86_64-pc-windows-msvc')
        (self.root / 'keep').write_text('entry\n')
        filters = [([], True), (['--strip-all'], False), (['--discard-all'], True), (['--retain-symbols-file=' + str(self.root / 'keep')], False)]
        for fatal in [False, True]:
            for index, (flags, warned) in enumerate(filters):
                for reference in self.references():
                    result, image = self.image([obj], ['target=0x140002000'], [*flags, *(['--fatal-warnings'] if fatal else [])], reference,
                        output=f'filter-{index}-{fatal}-{reference}.exe')
                    self.assertEqual(result.returncode == 0, not (fatal and warned), result.stderr.decode())
                    self.assertEqual(b'stripping non-representable symbol' in result.stderr, warned)
                    self.assertEqual(image.exists(), not (fatal and warned))
        missing = self.obj('missing', '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n.quad target,missing\n', 'x86_64-pc-windows-msvc')
        for flags in [['--noinhibit-exec'], ['--noinhibit-exec', '--fatal-warnings'], ['--noinhibit-exec', '--fatal-warnings', '--strip-all']]:
            for reference in self.references():
                with self.subTest(partial_flags=flags, reference=reference):
                    result, image = self.good([missing], ['target=0xffffffffffffffff'], flags, reference)
                    pe = Pe(image)
                    rva = pe.sections[b'.data'][1]
                    self.assertEqual(pe.integer(rva), (1 << 64) - 1)
                    self.assertEqual(pe.integer(rva + 8), pe.base + rva)
                    symbols = coff_symbols(image)
                    self.assertNotIn('target', symbols)
                    if '--strip-all' not in flags:
                        self.assertEqual(symbols['missing'], (0, 0))

    def test_F1302_personality_controls_and_32bit_representable_value(self):
        obj = self.obj('control', '.text\n.globl entry\nentry:mov $42,%eax;ret\n', 'x86_64-pc-windows-msvc')
        for flavor in ['ld.lld', 'lld-link']:
            for reference in self.references():
                with self.subTest(flavor=flavor, reference=reference):
                    _, image = self.good([obj], reference=reference, flavor=flavor)
                    self.execute(image, 42)
                    flags = ['--defsym=target=0x140002000'] if flavor == 'lld-link' else []
                    result, _ = self.image([obj], ['target=0x140002000'], flags, reference, flavor=flavor)
                    self.assertEqual(result.returncode == 0, flavor == 'lld-link', result.stderr.decode())
                    if flavor == 'lld-link':
                        self.assertIn(b'defsym', result.stderr)
        obj32 = self.obj('control32', '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n.long target\n', 'i686-pc-windows-msvc')
        for reference in self.references():
            _, image = self.good([obj32], ['target=0xffffffff'], reference=reference, wide=False)
            pe = Pe(image)
            self.assertEqual(pe.bits, 32)
            self.assertEqual(pe.integer(pe.sections[b'.data'][1], 4), 0xffffffff)

    def test_F1302_null_retained_edit_and_high_word_change_match_fresh(self):
        if options.reference_only:
            return
        source = '.text\n.globl entry\nentry:mov $42,%eax;ret\n.data\n.quad target\n'
        for policy in [[], ['--noinhibit-exec', '--fatal-warnings']]:
            obj = self.obj('warm', source, 'x86_64-pc-windows-msvc')
            for spelling in ['0xffffffffffffffff', '0x140003000', '0x240003000']:
                result, image = self.good([obj], ['target=' + spelling], policy, warm=True)
                expected = int(spelling, 16)
                pe = Pe(image)
                self.assertEqual(pe.integer(pe.sections[b'.data'][1]), expected)
                _, fresh = self.good([obj], ['target=' + spelling], [*policy, '--incremental'], output='fresh/out.exe')
                self.assertEqual(image.read_bytes(), fresh.read_bytes())
                result, _ = self.good([obj], ['target=' + spelling], policy, warm=True)
                self.assertIn(b'bald: null-link:', result.stderr)
            self.obj('warm', source.replace('$42', '$43'), 'x86_64-pc-windows-msvc')
            result, image = self.good([obj], ['target=0x240003000'], policy, warm=True)
            _, fresh = self.good([obj], ['target=0x240003000'], [*policy, '--incremental'], output='fresh/out.exe')
            self.assertEqual(image.read_bytes(), fresh.read_bytes())
            self.assertIn(b'bald: patch-link:', result.stderr)
            self.execute(image, 43)


if __name__ == '__main__':
    import unittest
    unittest.main()
