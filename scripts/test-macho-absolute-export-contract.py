#!/usr/bin/env python3
"""Dyld's absolute export payload is the raw value, independent of image base."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, macho


def exports(path):
    data = path.read_bytes()
    for cmd, payload in macho(path)['commands']:
        if cmd in (0x22, 0x80000022, 0x80000033):
            offset, size = struct.unpack_from('<II', payload, 8 if cmd == 0x80000033 else 40)
            trie = data[offset:offset + size]
            break
    else:
        raise AssertionError('missing export trie')

    def uleb(at):
        value = shift = 0
        while True:
            byte = trie[at]
            at += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, at
            shift += 7

    result = {}

    def visit(at, name):
        size, body = uleb(at)
        end = body + size
        if size:
            flags, value = uleb(body)
            address, _ = uleb(value)
            result[name] = (flags, address)
        count, at = trie[end], end + 1
        for _ in range(count):
            stop = trie.index(0, at)
            label = trie[at:stop].decode()
            child, at = uleb(stop + 1)
            visit(child, name + label)

    visit(0, '')
    return result


class AbsoluteExports(Audit):
    def test_values_and_aliases_survive_nonzero_bases_and_cached_edits(self):
        stub = self.root / 'libSystem.tbd'
        stub.write_text('--- !tapi-tbd\ntbd-version: 4\n'
                        'targets: [ arm64-macos, x86_64-macos ]\n'
                        'install-name: /usr/lib/libSystem.B.dylib\n'
                        'exports:\n  - targets: [ arm64-macos, x86_64-macos ]\n'
                        '    symbols: [ dyld_stub_binder ]\n...\n')
        for arch in ['arm64', 'x86_64']:
            for kind in ['executable', 'dylib']:
                flags = ['-arch', arch, '-platform_version', 'macos', '13.0', '13.0',
                         '-alias', '_abs', '_alias']
                if kind == 'dylib':
                    flags += ['-dylib', '-image_base', '0x100000000', '-no_fixup_chains']
                for value in [0x1234, 0, 0x100001234, 0x1234]:
                    with self.subTest(arch=arch, kind=kind, value=hex(value)):
                        obj = self.obj('absolute', '.text\n.globl _main\n_main:ret\n'
                                       f'.globl _abs\n_abs={value}\n', arch + '-apple-macos13')
                        for warm in [True, False]:
                            result, image = self.link('ld64.lld', [obj, stub],
                                                      flags + ([] if warm else ['--incremental']),
                                                      output='out' if warm else 'fresh/out', warm=warm)
                            self.assertEqual(result.returncode, 0, result.stderr.decode())
                            table = exports(image)
                            self.assertEqual(table['_abs'], (2, value))
                            self.assertEqual(table['_alias'], (2, value))
                            self.assertEqual(macho(image)['symbols']['_abs'][3], value)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
