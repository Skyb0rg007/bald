#!/usr/bin/env python3
"""F649: AArch64 PAuth notes/build attributes remain one checked ABI contract.

Requires a clang with AArch64 .aeabi_subsection assembly support (LLVM 23).
An extracted SDK may require its lib directories in LD_LIBRARY_PATH.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()


def core(path):
    image = elf(path)
    section = image['sections'].get('.note.gnu.property')
    if section is None:
        return None
    _, data = section
    order = image['endian']
    _, size, kind = struct.unpack_from(order + 'III', data)
    assert kind == 5 and data[12:16] == b'GNU\0'
    at, end = 16, 16 + size
    while at < end:
        kind, size = struct.unpack_from(order + 'II', data, at)
        if kind == 0xc0000001:
            assert size == 16
            return struct.unpack_from(order + 'QQ', data, at + 8)
        at += 8 + (size + 7) // 8 * 8
    return None


class PAuthMetadata(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-pauth-metadata-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / 'ld.lld'
        self.binary.symlink_to(ARGS.bald)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        return result

    def obj(self, name, marker, schema=1, big=False, function=None):
        function = function or name
        source = f'.text\n.globl {function}\n{function}: ret\n'
        if marker in ('note', 'both'):
            source += ('.section .note.gnu.property,"a",@note\n.p2align 3\n'
                       '.word 4,24,5\n.asciz "GNU"\n.word 0xc0000001,16\n'
                       f'.quad 0x10000002,{schema}\n')
        if marker in ('attr', 'both'):
            source += ('.aeabi_subsection aeabi_pauthabi, required, uleb128\n'
                       f'.aeabi_attribute 1, 0x10000002\n.aeabi_attribute 2, {schema}\n')
        path = self.root / f'{name}.s'
        path.write_text(source)
        output = path.with_suffix('.o')
        result = self.run_tool([ARGS.clang, '--target=aarch64_be-linux-gnu' if big else
                                '--target=aarch64-linux-gnu', '-c', path, '-o', output])
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def link(self, objects, flags=(), reference=False):
        output = self.root / ('reference' if reference else 'own')
        output.unlink(missing_ok=True)
        command = [reference_lld('ld.lld') if reference else self.binary]
        if not reference:
            command += ['--no-fork', '--threads=1']
        result = self.run_tool([*command, *objects, *flags, '-o', output])
        return result, output

    def test_note_and_required_attributes_emit_the_same_core_info(self):
        for big in [False, True]:
            for marker in ['note', 'attr', 'both']:
                obj = self.obj('_start', marker, big=big)
                for flags in [[], ['-pie'], ['-shared'], ['-r']]:
                    for reference in [True, False]:
                        with self.subTest(big=big, marker=marker, flags=flags, reference=reference):
                            result, output = self.link([obj], flags, reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(core(output), (0x10000002, 1))
                            # A partial must carry the contract through another linker.
                            if flags == ['-r']:
                                partial = self.root / 'partial.o'
                                output.rename(partial)
                                result, output = self.link([partial], ['-pie'], reference)
                                self.assertEqual(result.returncode, 0, result.stderr)
                                self.assertEqual(core(output), (0x10000002, 1))

    def test_mismatched_schemas_are_refused_for_each_input_encoding(self):
        for markers in [('note', 'note'), ('attr', 'attr'), ('note', 'attr')]:
            for big in [False, True]:
                first = self.obj('_start', markers[0], big=big)
                second = self.obj('other', markers[1], schema=2, big=big)
                for flags in [['-pie'], ['-r']]:
                    for reference in [True, False]:
                        result, output = self.link([first, second], flags, reference)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(b'incompatible values of AArch64 PAuth', result.stderr)
                        self.assertFalse(output.exists())

    def test_missing_core_info_report_policy(self):
        first = self.obj('_start', 'attr')
        second = self.obj('other', 'none')
        for level in ['none', 'warning', 'error']:
            for reference in [True, False]:
                result, output = self.link([first, second], ['-pie', '-z', f'pauth-report={level}'], reference)
                self.assertEqual(result.returncode, 1 if level == 'error' else 0, result.stderr)
                if level != 'none':
                    self.assertIn(b'other.o', result.stderr)
                    self.assertIn(b'PAuth', result.stderr)
                if level != 'error':
                    self.assertEqual(core(output), (0x10000002, 1))


if __name__ == '__main__':
    unittest.main()
