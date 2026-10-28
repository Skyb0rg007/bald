#!/usr/bin/env python3
"""PE startup inference retains plain and decorated application definitions."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


def startup(image):
    data = image.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    optional = pe+24
    entry = struct.unpack_from('<I', data, optional+16)[0]
    subsystem = struct.unpack_from('<H', data, optional+68)[0]
    start = optional+struct.unpack_from('<H', data, pe+20)[0]
    for index in range(struct.unpack_from('<H', data, pe+6)[0]):
        virtual, rva, raw, offset = struct.unpack_from('<IIII', data, start+40*index+8)
        if rva <= entry < rva+virtual:
            return subsystem, data[offset+entry-rva:offset+entry-rva+6]
    raise AssertionError('entry has no backing section')


class EntryInference(Audit):
    def test_startup_and_subsystem_for_plain_and_decorated_names(self):
        apps = ['main', 'wmain', 'WinMain', 'wWinMain']
        starts = ['mainCRTStartup', 'wmainCRTStartup', 'WinMainCRTStartup', 'wWinMainCRTStartup']
        for i386 in [False, True]:
            prefix = '_' if i386 else ''
            target = 'i686-windows-msvc' if i386 else 'x86_64-windows-msvc'
            for index, app in enumerate(apps):
                spellings = [prefix+app, '?'+app+'@@YAHXZ']
                if i386:
                    spellings += ['_'+app+'@16', '@'+app+'@16', app+'@@16']
                for spelling in spellings:
                    code = '.text\n'
                    for number, name in enumerate(starts):
                        code += f'.globl {prefix+name}\n{prefix+name}: movl ${11+number}, %eax\nret\n'
                    code += f'.globl "{spelling}"\n"{spelling}": ret\n'
                    obj = self.obj('entry', code, target=target)
                    observations = []
                    for reference in [True, False]:
                        result, image = self.link('lld-link', [obj], ['/nodefaultlib', '/safeseh:no'], output='entry.exe', reference=reference)
                        self.assertEqual(result.returncode, 0, (target, spelling, result.stderr))
                        observations.append(startup(image))
                    self.assertEqual(*observations, (target, spelling))
                    self.assertEqual(observations[0], (3 if index < 2 else 2, b'\xb8'+struct.pack('<I', 11+index)+b'\xc3'))


if __name__ == '__main__':
    unittest.main()
