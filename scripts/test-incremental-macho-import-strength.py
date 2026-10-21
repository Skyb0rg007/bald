#!/usr/bin/env python3
"""Independently decode retained pointer strengths across cached import edits."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
saved = sys.argv
sys.argv = [__file__, BINARY]
checks = load_script('test-incremental-macho-chains.py')
sys.argv = saved


def classic(image):
    commands = list(checks.commands(image))
    segments = [checks.u64(image, at + 24) for kind, at in commands if kind == 0x19]
    command = next(at for kind, at in commands if kind in [0x22, 0x80000022])
    start, size = struct.unpack_from('<II', image, command + 16)
    stream = image[start:start + size]
    cursor = segment = offset = ordinal = addend = 0
    name, weak, result = '', False, {}
    def leb(signed=False):
        nonlocal cursor
        value = shift = 0
        while True:
            byte = stream[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            shift += 7
            if not byte & 128:
                return value - (1 << shift) if signed and byte & 64 else value
    def bind():
        result[segments[segment] + offset] = ('bind', name, ordinal, weak, addend, None)
    while cursor < len(stream):
        byte = stream[cursor]
        cursor += 1
        opcode, immediate = byte & 240, byte & 15
        if opcode == 0: continue
        if opcode == 0x10: ordinal = immediate
        elif opcode == 0x20: ordinal = leb()
        elif opcode == 0x30: ordinal = immediate - 16 if immediate else 0
        elif opcode == 0x40:
            end = stream.index(0, cursor)
            name = stream[cursor:end].decode()
            cursor, weak = end + 1, bool(immediate & 1)
        elif opcode == 0x50: assert immediate == 1
        elif opcode == 0x60: addend = leb(True)
        elif opcode == 0x70: segment, offset = immediate, leb()
        elif opcode == 0x80: offset += leb()
        elif opcode == 0x90: bind(); offset += 8
        elif opcode == 0xa0: bind(); offset += 8 + leb()
        elif opcode == 0xb0: bind(); offset += 8 + immediate * 8
        elif opcode == 0xc0:
            count, skip = leb(), leb()
            for _ in range(count): bind(); offset += 8 + skip
        else: raise AssertionError(hex(byte))
    return result


class ImportStrength(unittest.TestCase):
    def test_retained_pointer_strength_and_library_policy(self):
        for arch in ['x86_64', 'arm64', 'arm64e']:
            for chained in [False, True]:
                for flat in [False, True]:
                    for forced in [False, True]:
                        with self.subTest(arch=arch, chained=chained, flat=flat, forced=forced):
                            self.exercise(arch, chained, flat, forced)

    def test_retained_out_of_line_addends(self):
        for arch in ['x86_64', 'arm64', 'arm64e']:
            for chained in [False, True]:
                with self.subTest(arch=arch, chained=chained):
                    self.exercise(arch, chained, False, False, wide=True)

    def exercise(self, arch, chained, flat, forced, wide=False):
        with tempfile.TemporaryDirectory(prefix='bald-import-strength-') as directory:
            d = Path(directory)
            def run(args, fresh=False):
                result = subprocess.run(args, cwd=d, capture_output=True, timeout=60,
                    env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1'))
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                return result.stderr.decode(errors='replace')
            def assemble(name, source):
                (d/f'{name}.s').write_text(source + '\n.subsections_via_symbols\n')
                run(['clang', '-target', arch + '-apple-macos14', '-c', name + '.s', '-o', name + '.o'])
            (d/'provider.tbd').write_text("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, arm64e-macos, x86_64-macos ]\ninstall-name: '/bald-strength-provider.dylib'\nexports:\n  - targets: [ arm64-macos, arm64e-macos, x86_64-macos ]\n    symbols: [ _foreign ]\n...\n")
            extra = '.space 8192\n.globl _retained_far\n_retained_far:.quad _foreign+0x10000000000\n.globl _retained_negative\n_retained_negative:.quad _foreign-0x10000000000\n' if wide else ''
            assemble('entry', '.text\n.globl _entry\n_entry: ret\n.weak_reference _foreign\n.data\n.p2align 3\n.globl _retained_ptr\n_retained_ptr:.quad _foreign+3\n' + extra)
            flags = ['--no-fork', '--threads=1', '--stats', '--incremental', '-dylib', '-arch', arch,
                '-platform_version', 'macos', '14', '14', '-install_name', '/strength.dylib',
                '-fixup_chains' if chained else '-no_fixup_chains',
                *(['-flat_namespace'] if flat else []), *(['-weak_library'] if forced else []),
                'provider.tbd', 'entry.o', 'edit.o']
            for step, weak in enumerate([False, True, False, True]):
                assemble('edit', ('.weak_reference _foreign\n' if weak else '') +
                    '.data\n.p2align 3\n.globl _edited_ptr\n_edited_ptr:.quad _foreign+7\n' + f'.long {step}\n')
                log = run([BINARY, *flags, '-o', 'out.dylib'])
                if step: self.assertIn('patch-link:', log, log)
                run([BINARY, *flags, '-o', 'fresh.dylib'], True)
                for path in ['out.dylib', 'fresh.dylib']:
                    image = (d/path).read_bytes()
                    checks.verify_signature(image)
                    commands = list(checks.commands(image))
                    actual_chains = any(kind == 0x80000034 for kind, _ in commands)
                    self.assertEqual(actual_chains, chained or arch == 'arm64e')
                    pointers = checks.decoded_chains(image)[0] if actual_chains else classic(image)
                    symbols = checks.symbols(image)
                    expected = [('_retained_ptr', 3), ('_edited_ptr', 7)]
                    if wide: expected += [('_retained_far', 1 << 40), ('_retained_negative', -(1 << 40))]
                    for name, addend in expected:
                        self.assertEqual(pointers[symbols[name]], ('bind', '_foreign', -2 if flat else 1, weak or forced, addend, None), (arch, chained, flat, forced, step, path, log))
                    symtab = next(at for kind, at in commands if kind == 2)
                    strings = checks.u32(image, symtab + 16)
                    for index in range(checks.u32(image, symtab + 12)):
                        at = checks.u32(image, symtab + 8) + index * 16
                        name = strings + checks.u32(image, at)
                        if image[name:image.index(0, name)] == b'_foreign':
                            self.assertEqual(bool(struct.unpack_from('<H', image, at + 6)[0] & 0x40), weak or forced)
                    library = next((kind, at) for kind, at in commands if kind in [0xc, 0x80000018])
                    self.assertEqual(library[0] == 0x80000018, weak or forced, (path, log))
                self.assertIn('null-link:', run([BINARY, *flags, '-o', 'out.dylib']))


if __name__ == '__main__':
    unittest.main()
