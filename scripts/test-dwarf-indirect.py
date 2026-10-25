#!/usr/bin/env python3
"""F49: indirect indexed forms keep their semantic class in .gdb_index."""
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')


def fixture(form, depth):
    ranges = form == 0x23
    abbrev = bytes([1, 0x11, 0, 0x11, 1, 0x55 if ranges else 0x12,
                    0x16 if depth else form, 0x73, 0x17, 0x74, 0x17, 0, 0, 0])
    width = {0x2a: 2, 0x2b: 3, 0x2c: 4}.get(form, 1)
    body = struct.pack('<HBBI', 5, 1, 8, 0) + b'\1' + struct.pack('<Q', 0x401000)
    if depth:
        body += b'\x16' * (depth - 1) + bytes([form])
    body += int(not ranges).to_bytes(width, 'little') + struct.pack('<II', 8, 12)
    info = struct.pack('<I', len(body)) + body
    addr = struct.pack('<IHBBQQ', 20, 5, 8, 0, 0x401000, 0x401020)
    rnglists = struct.pack('<IHBBII', 30, 5, 8, 0, 1, 4)
    rnglists += b'\6' + struct.pack('<QQ', 0x401000, 0x401020) + b'\0'
    pubs = struct.pack('<IHIII', 14, 2, 0, len(info), 0)
    return {'.debug_info': info, '.debug_abbrev': abbrev, '.debug_addr': addr,
            '.debug_rnglists': rnglists, '.debug_gnu_pubnames': pubs,
            '.debug_gnu_pubtypes': pubs}


def index_ranges(path):
    data = path.read_bytes()
    start = struct.unpack_from('<Q', data, 40)[0]
    width, count, names = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, start + i * width)
                for i in range(count)]
    row = sections[names]
    strings = data[row[4]:row[4] + row[5]]
    row = next(row for row in sections
               if strings[row[0]:].split(b'\0', 1)[0] == b'.gdb_index')
    index = data[row[4]:row[4] + row[5]]
    header = struct.unpack_from('<6I', index)
    return [struct.unpack_from('<QQI', index, at)
            for at in range(header[3], header[4], 20)]


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires native x86-64 Linux and the ELF toolchain')
class Indirect(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bald-f49-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, BALD_CACHE='0')
        self.high = 0x401020
        (self.root / 'main.s').write_text('.text\n.globl _start\n_start:\n.rept 32\nnop\n.endr\n'
                                        'mov $60,%eax; mov $23,%edi; syscall\n')
        self.run_tool(['as', 'main.s', '-o', 'main.o'])

    def run_tool(self, args, env=None):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=env or self.env,
                                capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, 0, f'{args}\n{result.stderr}')
        return result

    def obj(self, form, depth, end=32):
        self.high = 0x401000 + end
        lines = [(self.root / 'main.s').read_text()]
        def raw(data):
            if data:
                lines.append('.byte ' + ','.join(map(str, data)))
        for name, data in fixture(form, depth).items():
            lines.append(f'.section {name},"",@progbits')
            if name == '.debug_info':
                raw(data[:13])
                lines.append('.quad _start')
                raw(data[21:])
            elif name == '.debug_addr':
                raw(data[:8])
                lines.append(f'.quad _start, _start+{end}')
            elif name == '.debug_rnglists':
                raw(data[:17])
                lines.append(f'.quad _start, _start+{end}')
                raw(data[33:])
            else:
                raw(data)
        (self.root / 'debug.s').write_text('\n'.join(lines))
        self.run_tool(['as', 'debug.s', '-o', 'debug.o'])
        self.run_tool(['llvm-dwarfdump', '--verify', 'debug.o'])

    def link(self, linker, output='out', cache='0', extra=()):
        bald = Path(linker) == BINARY
        result = self.run_tool([linker, *(['--no-fork', '--threads=1'] if bald else []),
                               '--gdb-index', '-Ttext=0x401000', 'debug.o', '-o', output, *extra],
                              env=dict(self.env, BALD_CACHE=cache))
        self.assertEqual(index_ranges(self.root / output), [(0x401000, self.high, 0)])
        self.assertEqual(subprocess.run([self.root / output], timeout=10).returncode, 23)
        return result

    def test_indexed_high_pc_and_ranges_direct_and_indirect(self):
        for form in [0x1b, 0x29, 0x2a, 0x2b, 0x2c, 0x23]:
            for depth in [0, 1, 2, 64]:
                with self.subTest(form=hex(form), depth=depth):
                    self.obj(form, depth)
                    self.link(LLD)
                    self.link(BINARY)

    def test_edited_warm_indexes_match_fresh(self):
        cache = str(self.root / 'cache')
        traces = []
        for form, depth, end in [(0x29, 1, 16), (0x23, 2, 32), (0x29, 0, 16), (0x1b, 64, 32)]:
            self.obj(form, depth, end)
            result = self.link(BINARY, cache=cache, extra=['--stats'])
            self.link(BINARY, 'fresh')
            self.assertEqual((self.root / 'out').read_bytes(), (self.root / 'fresh').read_bytes())
            traces.append(result.stderr)
            traces.append(self.link(BINARY, cache=cache, extra=['--stats']).stderr)
        self.assertIn('debug-index', '\n'.join(traces))
        if os.environ.get('BALD_F49_TRACE'):
            print('\n'.join(traces))

    def test_f49_neighbor_cu_cannot_complete_a_truncated_indirect_value(self):
        for form in [0x2c, 0x23]:
            for compression in [None, 'zlib', 'zlib-gnu']:
                self.obj(form, 2)
                sections = fixture(form, 2)
                # End the first CU at its indexed value. The default bases
                # are sufficient, so remove the optional trailing base attrs.
                abbrev = sections['.debug_abbrev'].replace(b'\x73\x17\x74\x17', b'')
                valid = sections['.debug_info'][:-8]
                valid = struct.pack('<I', len(valid) - 4) + valid[4:]
                truncated = valid[:-1]
                truncated = struct.pack('<I', len(truncated) - 4) + truncated[4:]
                pubs = (struct.pack('<IHIII', 14, 2, 0, len(truncated), 0) +
                        struct.pack('<IHIII', 14, 2, len(truncated), len(valid), 0))
                for name, data in [('info', truncated + valid), ('abbrev', abbrev), ('pubs', pubs)]:
                    (self.root / (name + '.bin')).write_bytes(data)
                self.run_tool(['llvm-objcopy', '--update-section', '.debug_info=info.bin',
                               '--update-section', '.debug_abbrev=abbrev.bin',
                               '--update-section', '.debug_gnu_pubnames=pubs.bin',
                               '--update-section', '.debug_gnu_pubtypes=pubs.bin', 'debug.o'])
                if compression:
                    self.run_tool(['objcopy' if compression == 'zlib-gnu' else 'llvm-objcopy',
                                   '--compress-debug-sections=' + compression, 'debug.o'])
                result = subprocess.run([BINARY, '--no-fork', '--threads=1', '--gdb-index',
                                         'debug.o', '-o', 'invalid'], cwd=self.root,
                                        env=self.env, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0, (form, compression, result.stderr))
                self.assertNotIn(b'panicked', result.stderr)


if __name__ == '__main__':
    unittest.main()
