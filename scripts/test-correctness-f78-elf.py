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
                for stack in ['execstack', 'noexecstack']:
                    for loader in ['/audit/loader', '']:
                        out = root / 'out'
                        flags = ['--dynamic-linker=' + loader] if loader else ['--no-dynamic-linker']
                        result = subprocess.run([BALD, '--no-fork', '--threads=1', '-pie', '-z', stack,
                                                 *flags, str(obj), '-o', str(out)], capture_output=True, text=True,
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
                                if kind == 3:
                                    interps.append(data[offset:offset + size].rstrip(b'\0').decode())
                                if kind == 0x6474e551:
                                    stacks.append(bool(perms & 1))
                            self.assertEqual(interps, [loader] if loader else [])
                            self.assertEqual(stacks, [stack == 'execstack'])


if __name__ == '__main__':
    unittest.main()
