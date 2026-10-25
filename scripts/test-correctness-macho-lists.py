#!/usr/bin/env python3
"""F265/F266/F97: full Mach-O policy, byte identities and retained edits."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


def image(path):
    data = path.read_bytes()
    symbols, exports = {}, set()
    at = 32
    trie = b''
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd == 2:
            syms, count, strings = struct.unpack_from('<III', data, at + 8)
            for i in range(count):
                name, kind, _, _, value = struct.unpack_from('<IBBHQ', data, syms + i * 16)
                if not kind & 0xe0:
                    start = strings + name
                    symbols[data[start:data.index(0, start)]] = value
        if cmd in (0x80000022, 0x80000033):
            off, length = struct.unpack_from('<II', data, at + (40 if cmd == 0x80000022 else 8))
            trie = data[off:off + length]
        at += size
    def uleb(at):
        value, shift = 0, 0
        while True:
            byte = trie[at]
            at += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, at
            shift += 7
    def walk(at, name):
        terminal, at = uleb(at)
        if terminal:
            exports.add(name)
        at += terminal
        count = trie[at]
        at += 1
        for _ in range(count):
            end = trie.index(0, at)
            edge = trie[at:end]
            child, at = uleb(end + 1)
            walk(child, name + edge)
    if trie:
        walk(0, b'')
    return exports, symbols


class Lists(Audit):
    def flags(self, arch, extra=()):
        return ['-arch', arch, '-dylib', '-platform_version', 'macos', '11', '11',
                '-install_name', '/audit', '-no_uuid', *extra]

    def test_f265_accumulation(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.obj('names', '.subsections_via_symbols\n.text\n' + ''.join(
                f'.globl {name}\n{name}: ret\n' for name in ['_foo', '_bar', '_baz']), arch + '-apple-macos11')
            foo, bar, empty = [self.root / name for name in ['foo', 'bar', 'empty']]
            for path, data in [(foo, b'_foo\n'), (bar, b'_bar\n'), (empty, b'')]:
                path.write_bytes(data)
            for kind in ['exported', 'unexported']:
                foo.write_bytes(b'_foo\n')
                option, single = '-' + kind + '_symbols_list', '-' + kind + '_symbol'
                for flags, wanted in [([option, foo, option, bar], {b'_foo', b'_bar'}),
                                      ([option, bar, option, foo], {b'_foo', b'_bar'}),
                                      ([single, '_foo', option, bar], {b'_foo', b'_bar'}),
                                      ([option, foo, single, '_bar'], {b'_foo', b'_bar'}),
                                      ([option, foo, option, empty], {b'_foo'}),
                                      ([option, empty], set())]:
                    expected = wanted if kind == 'exported' else {b'_foo', b'_bar', b'_baz'} - wanted
                    with self.subTest(arch=arch, kind=kind, flags=flags):
                        for reference in [True, False]:
                            r, path = self.link('ld64.lld', [obj], self.flags(arch, flags), reference=reference)
                            self.assertEqual(r.returncode, 0, r.stderr)
                            self.assertEqual(image(path)[0], expected)
                # Editing a list invalidates the retained policy in both directions.
                for content in [b'_foo\n', b'_bar\n', b'']:
                    foo.write_bytes(content)
                    path, _ = self.compare('ld64.lld', [obj], self.flags(arch, [option, foo]))
                    wanted = set(content.splitlines())
                    self.assertEqual(image(path)[0], wanted if kind == 'exported' else {b'_foo', b'_bar', b'_baz'} - wanted)



if __name__ == '__main__':
    unittest.main()
