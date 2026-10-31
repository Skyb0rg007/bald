#!/usr/bin/env python3
"""F2180/F2184: image-base alternate targets and GNU header aliases."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit


class PeAliases(Audit):
    def test_i386_image_base_alternate_target(self):
        for directive in [False, True]:
            asm = '.text\n.globl _start\n_start: movl $fallback, %eax; ret\n'
            if directive:
                asm += '.section .drectve,"yn"\n.ascii " /alternatename:fallback=___ImageBase"\n'
            obj = self.obj('base', asm, target='i686-pc-windows-msvc')
            for flavor in (['lld-link', 'ld.lld'] if directive else ['lld-link']):
                flags = (['/entry:start', '/subsystem:console', '/nodefaultlib', '/safeseh:no']
                         if flavor == 'lld-link' else ['-m', 'i386pe', '-e', '_start'])
                if not directive:
                    flags += ['/alternatename:fallback=___ImageBase']
                result, image = self.link(flavor, [obj], flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                data = image.read_bytes()
                pe = struct.unpack_from('<I', data, 60)[0]
                base = struct.unpack_from('<I', data, pe + 52)[0]
                sections = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
                raw = struct.unpack_from('<I', data, sections + 20)[0]
                self.assertEqual(struct.unpack_from('<I', data, raw + 1)[0], base)

    def test_gnu_header_aliases(self):
        for target, emulation in [('x86_64-w64-windows-gnu', 'i386pep'),
                                  ('i686-w64-windows-gnu', 'i386pe')]:
            obj = self.obj('header', '.text\n.globl start\nstart: ret\n', target=target)
            aliases = ['dynamicbase', 'nxcompat']
            if emulation == 'i386pep':
                aliases += ['high-entropy-va']
            for name in aliases:
                for prefix in ['--', '-']:
                    outputs = []
                    for spelling in ['no-', 'disable-']:
                        result, image = self.link('bald', [obj], ['-m', emulation, '-e', 'start',
                                                                 prefix + spelling + name])
                        self.assertEqual(result.returncode, 0, result.stderr)
                        data = image.read_bytes()
                        pe = struct.unpack_from('<I', data, 60)[0]
                        outputs.append(struct.unpack_from('<H', data, pe + 94)[0])
                    self.assertEqual(*outputs)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
