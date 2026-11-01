#!/usr/bin/env python3
"""Complete-link and retained-edit regressions for F340/F341/F350–F356."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import load_script

BINARY = Path(sys.argv.pop(1)).resolve()
META = load_script('test-correctness-positional-augmentation.py')


def sections(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    table = headers[names]
    strings = data[table[4]:table[4] + table[5]]
    return {strings[h[0]:].split(b'\0', 1)[0]: (h[1], h[3], data[h[4]:h[4] + h[5]])
            for h in headers if h[1] == 1 or h[1] == 7}


class SiblingScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-script-siblings-')
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        for driver in ('ld', 'ld.lld'):
            (self.work / driver).symlink_to(BINARY)
        (self.work / 'entry.s').write_text('''
.global _start
.text
_start: mov $7,%edi; mov $60,%eax; syscall
.data
.quad 1
.bss
.space 8
.section .tag,"a"
.byte 7,8,9
''')
        self.assertEqual(self.run_tool(['as', 'entry.s', '-o', 'entry.o']).returncode, 0)

    def run_tool(self, argv, cache='off'):
        return subprocess.run(list(map(str, argv)), cwd=self.work, capture_output=True,
                              timeout=60, env={**os.environ, 'BALD_CACHE': cache})

    def compare(self, text, mode, positional=False, decode=sections, execute=False):
        (self.work / 's.ld').write_text(text)
        flags = (['-shared'] if 'INHIBIT_COMMON_ALLOCATION' in text else []) + ['entry.o', *(['s.ld'] if positional else ['-T', 's.ld'])]
        ref = self.work / 'reference'
        ref.unlink(missing_ok=True)
        reference = self.run_tool(['ld' if mode == 'ld' else reference_lld('ld.lld'), *flags, '-o', ref])
        valid = reference.returncode == 0
        for cache in ('cache', 'cache', 'off'):
            out = self.work / 'candidate'
            old = out.read_bytes() if out.exists() else None
            result = self.run_tool([self.work / mode, '--no-fork', '--threads=1', *flags, '-o', out], cache)
            self.assertEqual(result.returncode == 0, valid, (mode, text, reference.stderr, result.stderr))
            if valid:
                self.assertEqual(decode(out), decode(ref), (mode, text))
                if execute:
                    self.assertEqual(self.run_tool([out]).returncode, 7)
                    self.assertEqual(self.run_tool([ref]).returncode, 7)
            else:
                # GNU may remove stale outputs after opening the link; early
                # parser failures preserve them. Any survivor must be unchanged.
                if mode != 'ld' or out.exists():
                    self.assertEqual(out.read_bytes() if out.exists() else None, old)

    def test_frontend_grammar(self):
        for mode in ('ld', 'ld.lld'):
            for positional in (False, True):
                for text in (
                    'SECTIONS { ; }', 'SECTIONS { x = 1; ; }',
                    'SECTIONS { .text : { *(.text) } ; }',
                    'INHIBIT_COMMON_ALLOCATION',
                    'INPUT()', 'GROUP()', 'INPUT(AS_NEEDED())',
                    'INSERT AFTER .text;', 'x = 1; INSERT AFTER .text;',
                    'SECTIONS { .new : { *(.tag) } } ; INSERT AFTER .text;',
                    'SECTIONS { .new : { *(.tag) } } INSERT AFTER .text;',
                ):
                    if mode == 'ld' and positional and 'INSERT' in text:
                        continue  # GNU positional INSERT anchoring is a separate layout contract.
                    self.compare(text, mode, positional, decode=lambda p: (sections(p)[b'.new'][0], sections(p)[b'.new'][2]) if b'.new' in sections(p) else None)

    def test_type_reads_memory(self):
        for mode in ('ld', 'ld.lld'):
            for expression in ('ORIGIN(r)', 'LENGTH(r)', 'ORIGIN(alias) + LENGTH(r)'):
                self.compare('MEMORY { r : ORIGIN = 1, LENGTH = 6 } REGION_ALIAS("alias", r) '
                             'SECTIONS { . = 0x400000; .text : { *(.text) } '
                             f'.tag (TYPE = {expression}) : {{ *(.tag) }} }}', mode,
                             decode=lambda p: sections(p)[b'.tag'][0])

    def test_positional_new_sections_use_gnu_tail_and_lld_explicit_layout(self):
        for mode in ('ld', 'ld.lld'):
            for name in ('.mine', 'mine'):
                self.compare(f'SECTIONS {{ {name} : {{ target = .; *(.tag) }} }}', mode, True,
                             decode=lambda p: META.metadata(p, ['target'], [name]), execute=mode == 'ld')

    def test_lld_segment_spellings_are_script_paths(self):
        for name in ('rodata-segment', 'ldata-segment', 'rodata-segment=0x400000', 'ldata-segment=0x400000'):
            (self.work / name).write_text('SECTIONS { . = 0x400000; .text : { *(.text) } } marker = 17;')
            results = []
            for tool, output in ((self.work / 'ld.lld', 'candidate'), (reference_lld('ld.lld'), 'reference')):
                result = self.run_tool([tool, '-T' + name, 'entry.o', '-o', output])
                self.assertEqual(result.returncode, 0, result.stderr)
                results.append(META.metadata(self.work / output, ['marker'], ['.text']))
            self.assertEqual(*results)

    def test_first_raw_format_ignores_later_native_format(self):
        for name, text in [('first.ld', 'OUTPUT_FORMAT(binary) SECTIONS { .text : { *(.text) } .tag : { *(.tag) } /DISCARD/ : { *(.data .bss .note.GNU-stack) } }'), ('later.ld', 'OUTPUT_FORMAT(elf32-i386)')]:
            (self.work / name).write_text(text)
        results = []
        for tool, output in ((self.work / 'ld.lld', 'candidate'), (reference_lld('ld.lld'), 'reference')):
            result = self.run_tool([tool, 'entry.o', 'first.ld', 'later.ld', '-o', output])
            self.assertEqual(result.returncode, 0, result.stderr)
            results.append((self.work / output).read_bytes())
        self.assertEqual(*results)

    def test_positional_lld_binary_output(self):
        for byte in (7, 19):
            self.compare('OUTPUT_FORMAT(binary) SECTIONS { .text : { *(.text) } '
                         f'.tag : {{ BYTE({byte}) *(.tag) }} /DISCARD/ : {{ *(.data .bss .note.GNU-stack) }} }}',
                         'ld.lld', True, decode=lambda p: p.read_bytes())


if __name__ == '__main__':
    unittest.main()
