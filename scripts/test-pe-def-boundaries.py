#!/usr/bin/env python3
"""F263/F264 reference comparisons of DEF whitespace and VERSION contracts."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())


class Definitions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-def-boundaries-')
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        source = self.work / 'x.s'
        source.write_text('.text\n.globl foo\nfoo: ret\n')
        self.run_tool(['clang', '--target=x86_64-pc-windows-msvc', '-c', source,
                       '-o', self.work / 'x.obj'])

    def run_tool(self, argv):
        return subprocess.run([str(x) for x in argv], capture_output=True, text=True,
                              env=dict(os.environ, BALD_CACHE=getattr(self, 'cache', '0')), timeout=90)

    def compare(self, text, expected):
        definition = self.work / 'x.def'
        definition.write_text(text)
        for binary in [reference_lld('lld-link'), BINARY]:
            image = self.work / 'x.dll'
            # Repeat the same destination and definition to cover subprocess replay.
            for repeat in range(3):
                self.cache = '0' if repeat == 0 else str(self.work / 'cache')
                result = self.run_tool([binary, '/dll', '/noentry', '/nodefaultlib',
                                       self.work / 'x.obj', '/def:' + str(definition),
                                       '/out:' + str(image), '/implib:' + str(self.work / 'x.lib')])
                self.assertNotIn('panicked', result.stderr)
                self.assertEqual(result.returncode == 0, expected is not None,
                                 (binary, text, result.stderr))
                if expected is None:
                    continue
                data = image.read_bytes()
                opt = struct.unpack_from('<I', data, 60)[0] + 24
                pe = opt - 24
                sections = opt + struct.unpack_from('<H', data, pe + 20)[0]
                def offset(rva):
                    for i in range(struct.unpack_from('<H', data, pe + 6)[0]):
                        size, start, raw, file_at = struct.unpack_from('<IIII', data, sections + i * 40 + 8)
                        if start <= rva < start + min(size, raw):
                            return file_at + rva - start
                    self.fail(f'unmapped RVA {rva}')
                exports = offset(struct.unpack_from('<I', data, opt + 112)[0])
                name_at = offset(struct.unpack_from('<I', data, exports + 12)[0])
                module_name = data[name_at:data.index(0, name_at)].decode()
                self.assertEqual(module_name, 'x.dll')
                imports = self.run_tool(['llvm-readobj', '--coff-imports', self.work / 'x.lib'])
                self.assertEqual(imports.returncode, 0, imports.stderr)
                dependency = 'foo.dll' if 'LIBRARY' in text else 'x.dll'
                self.assertIn('File: ' + dependency + '\nFormat: COFF-import-file', imports.stdout)
                version = struct.unpack_from('<HH', data, opt + 44)
                stack = struct.unpack_from('<Q', data, opt + 72)[0]
                self.assertEqual((version, stack), expected, (binary, text, repeat))
                decoded = self.run_tool(['llvm-readobj', '--coff-exports', image])
                self.assertEqual(decoded.returncode, 0, decoded.stderr)
                self.assertEqual(decoded.stdout.count('Export {'), 1, decoded.stdout)
                self.assertIn('Name: foo\n', decoded.stdout)

    def test_version_width(self):
        for version, expected in [
            ('1.2', (1, 2)), ('65535.65535', (65535, 65535)),
            ('65536.2', (0, 2)), ('1.65536', (1, 0)),
            ('65537.65538', (1, 2)), ('4294967295.4294967295', (65535, 65535)),
            ('4294967296.2', None), ('010.020', (10, 20)),
            ('+1.2', None), ('1.+2', None), ('-1.2', None), ('0x1.2', None),
        ]:
            with self.subTest(version=version):
                self.compare('VERSION ' + version + '\nEXPORTS\nfoo\n',
                             (expected, 1048576) if expected is not None else None)

    def test_statement_controls(self):
        self.compare('EXPORTS foo DATA STACKSIZE 8192', ((0, 0), 8192))
        for text in ['STACKSIZE EXPORTS foo', 'VERSION EXPORTS foo', 'HEAPSIZE\nEXPORTS foo']:
            with self.subTest(text=text):
                self.compare(text, None)

    def test_statement_whitespace(self):
        for text, stack, version in [
            ('LIBRARY foo\nEXPORTS\nfoo\n', 1048576, (0, 0)),
            ('LIBRARY foo EXPORTS foo', 1048576, (0, 0)),
            ('LIBRARY\nfoo\nEXPORTS\nfoo', 1048576, (0, 0)),
            ('EXPORTS foo\nSTACKSIZE 8192\n', 8192, (0, 0)),
            ('EXPORTS foo STACKSIZE 8192', 8192, (0, 0)),
            ('STACKSIZE\n8192\nEXPORTS\nfoo', 8192, (0, 0)),
            ('LIBRARY foo\nVERSION 1.2 EXPORTS foo', 1048576, (1, 2)),
        ]:
            with self.subTest(text=text):
                self.compare(text, (version, stack))


if __name__ == '__main__':
    unittest.main()
