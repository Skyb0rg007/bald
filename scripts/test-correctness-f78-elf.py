#!/usr/bin/env python3
"""Header-level target-default audit; no cross runtime/sysroot required."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BALD = str(Path(sys.argv.pop(1)).resolve())


class Defaults(unittest.TestCase):
    def test_inferred_target_explicit_loader_and_stack_precedence(self):
        with tempfile.TemporaryDirectory(prefix='bald-f78-') as temporary:
            root = Path(temporary)
            for target in ['x86_64-linux-gnu', 'i386-linux-gnu', 'aarch64-linux-gnu',
                           'aarch64_be-linux-gnu', 'riscv64-linux-gnu',
                           'powerpc64le-linux-gnu', 's390x-linux-gnu']:
                obj = root / 'input.o'
                source = root / 'input.s'
                source.write_text('.text\n.globl _start\n_start:\n.byte 0\n')
                cc = subprocess.run(['clang', '-target', target, '-c', str(source), '-o', str(obj)], capture_output=True, text=True)
                self.assertEqual(cc.returncode, 0, cc.stderr)
                shared = root / 'libinput.so'
                dso = subprocess.run([BALD, '--no-fork', '--threads=1', '--shared', str(obj), '-o', str(shared)], capture_output=True, text=True, timeout=30)
                self.assertEqual(dso.returncode, 0, dso.stderr)
                for stack in ['execstack', 'noexecstack']:
                    for loader in [None, '/audit/loader', '']:
                        out = root / 'out'
                        flags = [] if loader is None else (['--dynamic-linker=' + loader, '-z', 'max-page-size=8192'] if loader else ['--no-dynamic-linker'])
                        inferred = {'x86_64-linux-gnu': '/lib64/ld-linux-x86-64.so.2', 'i386-linux-gnu': '/lib/ld-linux.so.2',
                                    'aarch64-linux-gnu': '/lib/ld-linux-aarch64.so.1', 'aarch64_be-linux-gnu': '/lib/ld-linux-aarch64_be.so.1',
                                    'riscv64-linux-gnu': '/lib/ld-linux-riscv64-lp64d.so.1', 'powerpc64le-linux-gnu': '/lib64/ld64.so.2',
                                    's390x-linux-gnu': '/lib/ld64.so.1'}[target]
                        expected_loader = inferred if loader is None else loader
                        expected_page = 8192 if loader else (65536 if target.startswith(('aarch64', 'powerpc')) else 4096)
                        result = subprocess.run([BALD, '--no-fork', '--threads=1', '-pie', '-z', stack,
                                                 *flags, str(obj), '--no-as-needed', str(shared), '-o', str(out)], capture_output=True, text=True,
                                                env=dict(os.environ, BALD_CACHE='0'), timeout=30)
                        with self.subTest(target=target, stack=stack, loader=loader):
                            self.assertEqual(result.returncode, 0, result.stderr)
                            data = out.read_bytes()
                            wide, endian = data[4] == 2, '<' if data[5] == 1 else '>'
                            phoff = struct.unpack_from(endian + ('Q' if wide else 'I'), data, 32 if wide else 28)[0]
                            stride, count = struct.unpack_from(endian + 'HH', data, 54 if wide else 42)
                            interps, stacks = [], []
                            for i in range(count):
                                at = phoff + i * stride
                                kind = struct.unpack_from(endian + 'I', data, at)[0]
                                if wide:
                                    perms = struct.unpack_from(endian + 'I', data, at + 4)[0]
                                    offset, _, _, size = struct.unpack_from(endian + 'QQQQ', data, at + 8)
                                else:
                                    offset, _, _, size, _, perms = struct.unpack_from(endian + 'IIIIII', data, at + 4)
                                if kind == 1:
                                    alignment = struct.unpack_from(endian + ('Q' if wide else 'I'), data, at + (48 if wide else 28))[0]
                                    self.assertEqual(alignment, expected_page)
                                if kind == 3:
                                    interps.append(data[offset:offset + size].rstrip(b'\0').decode())
                                if kind == 0x6474e551:
                                    stacks.append(bool(perms & 1))
                            self.assertEqual(interps, [expected_loader] if expected_loader else [])
                            self.assertEqual(stacks, [stack == 'execstack'])


if __name__ == '__main__':
    unittest.main()
