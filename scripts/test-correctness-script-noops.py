#!/usr/bin/env python3
"""Full ELF reference and retained-edit checks for F295, F296 and ignored-fill F298."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import require_gnu_ld

BINARY = Path(sys.argv.pop(1)).resolve()
SPEC = importlib.util.spec_from_file_location(
    'section_decoder', Path(__file__).with_name('discover-correctness-section-commands.py'))
DECODER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DECODER)
FEATURE_SPEC = importlib.util.spec_from_file_location(
    'symbol_decoder', Path(__file__).with_name('discover-correctness-script-builtins.py'))
SYMBOLS = importlib.util.module_from_spec(FEATURE_SPEC)
FEATURE_SPEC.loader.exec_module(SYMBOLS)


class Noops(unittest.TestCase):
    references = candidates = native_pairs = 0

    @classmethod
    def tearDownClass(cls):
        print(f"{cls.references} reference cases; {cls.candidates} candidate links; "
              f"{cls.native_pairs} native execution pairs")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-script-noops-')
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        for driver in ('ld', 'ld.lld'):
            (self.work / driver).symlink_to(BINARY)

    def run_tool(self, command, cache='0'):
        return subprocess.run(list(map(str, command)), cwd=self.work,
                              capture_output=True, timeout=30,
                              env={**os.environ, 'BALD_CACHE': cache})

    def object(self, bits, code):
        (self.work / 'entry.s').write_text('.global _start\n.text\n_start: ' + code + '\n')
        result = self.run_tool(['clang', f'-m{bits}', '-c', 'entry.s', '-o', 'entry.o'])
        self.assertEqual(result.returncode, 0, result.stderr)

    def links(self, text, bits, personality, decode, execute):
        (self.work / 'layout.ld').write_bytes(text if isinstance(text, bytes) else text.encode())
        driver = 'ld' if personality == 'gnu' else 'ld.lld'
        reference = 'ld' if personality == 'gnu' else reference_lld('ld.lld')
        options = ['-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                   '-T', 'layout.ld', 'entry.o', '-o']
        refpath = self.work / 'reference'
        refpath.write_bytes(b'reference prior output')
        result = self.run_tool([reference, *options, refpath])
        type(self).references += 1
        valid = result.returncode == 0
        expected = decode(refpath) if valid else None
        out = self.work / 'candidate'
        # Reused cache and output path, null link, fresh link, then restore the
        # cached route. The caller edits the same script between invocations.
        for cache in ('parse-cache', 'parse-cache', '0', 'parse-cache'):
            old = out.read_bytes() if out.exists() else None
            candidate = self.run_tool([self.work / driver, '--no-fork', '--threads=1',
                                       *options, out], cache)
            type(self).candidates += 1
            self.assertEqual(candidate.returncode == 0, valid,
                             (text, result.stderr, candidate.stderr))
            if not valid:
                # GNU can remove the output after an error; earlier parse
                # failures can leave it intact. LLD preserves prior bytes.
                if personality != 'gnu' or out.exists():
                    self.assertEqual(out.read_bytes() if out.exists() else None, old)
            if valid:
                self.assertEqual(decode(out), expected, (personality, text))
                current = out.read_bytes()
                if cache == '0':
                    self.assertEqual(current, previous, (personality, text))
                previous = current
                if execute:
                    type(self).native_pairs += 1
                    self.assertEqual(self.run_tool([out]).returncode,
                                     self.run_tool([refpath]).returncode)

    def test_ignored_commands_preserve_fills_and_trailer(self):
        require_gnu_ld(self)
        commands = ('CONSTRUCTORS', 'SORT(CONSTRUCTORS)',
                    'SORT_BY_NAME(CONSTRUCTORS)', 'CREATE_OBJECT_SYMBOLS')
        for bits in (32, 64):
            self.object(bits, 'nop' if bits == 32 else
                        'movzbl begin+4(%rip),%edi; mov $60,%eax; syscall')
            for personality in ('gnu', 'lld'):
                for command in commands:
                    for fill in ('0x1234', '0xabcdef', '0x12345678'):
                        for body in (f'FILL({fill}) . += 4; {command} . += 4;',
                                     f'{command} FILL({fill}) . += 8;',
                                     f'FILL({fill}) . += 4; {command} FILL({fill}) . += 4;'):
                            script = ('PHDRS { all PT_LOAD FLAGS(7); } SECTIONS { . = 0x400000; '
                                      '.text : { *(.text) } :all .result : { '
                                      'BYTE(17) begin = .; ' + body +
                                      ' tail = .; BYTE(34) } :all =0x5678 }')
                            self.links(script, bits, personality, DECODER.decode, bits == 64)

    def test_squad_personality_and_ignored_expression_effects(self):
        require_gnu_ld(self)
        for bits in (32, 64):
            self.object(bits, 'nop' if bits == 32 else
                        'mov $tail,%edi; sub $begin,%edi; mov $60,%eax; syscall')
            for personality in ('gnu', 'lld'):
                for operand in ('7', '-1', '0x123456789abcdef0', '_start', 'missing',
                                '1 / 0', '', '?', 'foo bar', '1 +', '1 /* ) */ / 0', '"x)"',
                                '(1 / 0) + missing', 'ASSERT(0,"unused")'):
                    script = ('PHDRS { all PT_LOAD FLAGS(7); } SECTIONS { . = 0x400000; '
                              '.text : { *(.text) } :all .result : { BYTE(17) begin = .; '
                              f'SQUAD({operand}) SQUAD(2) tail = .; BYTE(34) }} :all }}')
                    self.links(script, bits, personality, DECODER.decode, bits == 64)

    def test_squad_raw_quoted_bytes_and_missing_delimiters(self):
        self.object(64, 'mov $tail,%edi; sub $begin,%edi; mov $60,%eax; syscall')
        for operand in (b'"\xff)"', b'"\xc3)"', b'"unterminated', b'7'):
            ending = b')' if operand != b'7' else b''
            script = (b'PHDRS { all PT_LOAD FLAGS(7); } SECTIONS { . = 0x400000; '
                      b'.text : { *(.text) } :all .result : { BYTE(17) begin = .; '
                      b'SQUAD(' + operand + ending + b' tail = .; BYTE(34) } :all }')
            self.links(script, 64, 'lld', DECODER.decode, True)

    def test_empty_features_included_and_repeated(self):
        require_gnu_ld(self)
        self.object(64, 'mov $chosen,%edi; mov $60,%eax; syscall')
        for enabled in (False, True):
            for feature in ('', ' ', ',', ', ,', 'SANE_EXPR', ',SANE_EXPR,', 'UNKNOWN'):
                for included in (False, True):
                    directive = f'LD_FEATURE("{feature}")'
                    (self.work / 'feature.ld').write_text(directive)
                    prefix = 'LD_FEATURE("SANE_EXPR") ' if enabled else ''
                    prefix += 'INCLUDE feature.ld' if included else directive
                    for expression in ('s * 2', 's + 1', 's & 255', 'MIN(s,8)'):
                        script = (prefix + ' SECTIONS { . = 0x400004; .text : { s = .; '
                                  '*(.text) } chosen = ' + expression + '; }')
                        self.links(script, 64, 'gnu',
                                   lambda out: SYMBOLS.symbol(out, 'chosen'), True)


if __name__ == '__main__':
    unittest.main()
