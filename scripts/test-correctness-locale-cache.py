#!/usr/bin/env python3
"""F399: GNU-style links match patterns by bytes, whatever locale the environment names.

BALD_TEST_FORMAT=elf selects ELF-only shipping coverage; other formats skip.
"""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, elf


class LocaleCache(Audit):
    def setUp(self):
        super().setUp()
        self.locale = 'C'
        self.environment = {}

    def tool(self, args, cache=False):
        env = dict(os.environ, BALD_CACHE=str(self.root/'cache') if cache else 'off')
        for name in ['LDEMULATION', 'LC_ALL', 'LC_CTYPE', 'LC_COLLATE', 'LANG', 'LOCPATH']:
            env.pop(name, None)
        if self.locale is not None:
            env['LC_ALL'] = self.locale
        env.update(self.environment)
        return subprocess.run(list(map(str, args)), cwd=self.root, env=env,
                              capture_output=True, timeout=90)

    def exports(self, path):
        import struct
        image = elf(path)
        sections = image['sections']
        if '.dynsym' not in sections:
            return set()
        strings = sections['.dynstr'][1]
        header, symbols = sections['.dynsym']
        result = set()
        for at in range(0, len(symbols), header[9]):
            name, _, _, section, _, _ = struct.unpack_from('<IBBHQQ', symbols, at)
            text = strings[name:].split(b'\0', 1)[0].decode()
            if section and text in {'fé', 'fab', 'fe', 'fz'}:
                result.add(text)
        return result

    def test_locale_changes_leave_symbol_policies_alone(self):
        obj = self.obj('input', '.text\n.globl _start\n_start: ret\n.globl "fé"\n"fé": ret\n.globl fab\nfab: ret\n')
        version = self.root/'version.map'
        version.write_text('V { global: f?; local: *; };\n')
        dynamic = self.root/'dynamic.list'
        dynamic.write_text('{ f?; };\n')
        for flags in [['-shared', '--version-script', str(version)],
                      ['-pie', '--dynamic-list', str(dynamic)],
                      ['-pie', '--export-dynamic-symbol=f?']]:
            for locale in ['C', 'C', 'C.UTF-8', 'C.UTF-8', 'C', 'C.UTF-8']:
                self.locale = locale
                expected = set()
                # GNU ld matches characters of the locale: it agrees under C.
                if locale == 'C':
                    reference, path = self.link('bald', [obj], flags, output='reference', reference=True)
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    self.assertEqual(self.exports(path), expected)
                retained, _ = self.compare('bald', [obj], flags)
                self.assertEqual(self.exports(retained), expected)

    def test_symbol_patterns_ignore_ctype_and_collate_environment(self):
        locales = subprocess.run(['locale', '-a'], capture_output=True, text=True, check=True).stdout.lower()
        if 'en_us.utf8' not in locales:
            self.skipTest('requires en_US.utf8 to distinguish collation policies')
        obj = self.obj('input', '.text\n.globl "fé"\n"fé": ret\n.globl fe\nfe: ret\n.globl fz\nfz: ret\n')
        script = self.root/'version.map'
        self.locale = None
        for pattern, expected in [('f[a-z]', {'fe', 'fz'}), ('f?', {'fe', 'fz'})]:
            script.write_text(f'V {{ global: {pattern}; local: *; }};\n')
            flags = ['-shared', '--version-script', str(script)]
            for collate in ['C', 'en_US.utf8', 'bald-invalid-locale', 'C']:
                self.environment = {'LC_CTYPE': 'en_US.utf8', 'LC_COLLATE': collate, 'LANG': 'C'}
                # Under this CTYPE, GNU ld's `?` also takes the two-byte `é`.
                if pattern != 'f?':
                    reference, path = self.link('bald', [obj], flags, output='reference', reference=True)
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    self.assertEqual(self.exports(path), expected)
                output, _ = self.compare('bald', [obj], flags)
                self.assertEqual(self.exports(output), expected)


def load_tests(loader, tests, pattern):
    format = os.environ.get('BALD_TEST_FORMAT')
    if format not in {None, 'elf', 'pe', 'macho', 'wasm'}:
        raise ValueError('invalid BALD_TEST_FORMAT')
    return tests if format in {None, 'elf'} else unittest.TestSuite()


if __name__ == '__main__':
    LocaleCache.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
