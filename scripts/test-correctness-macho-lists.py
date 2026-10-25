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
    symbols, exports, external = {}, set(), set()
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
                    name = data[start:data.index(0, start)]
                    symbols[name] = value
                    if kind & 1 and kind & 14:
                        external.add(name)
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
    return exports, symbols, external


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


    def test_f266_byte_identity(self):
        for arch in ['x86_64', 'arm64']:
            for edge in ['leading', 'trailing']:
                for padding in [b'\xc2\xa0', b'\xe2\x80\x83', b'\xc2\x85', b'\xff']:
                    name = padding + b'_foo' if edge == 'leading' else b'_foo' + padding
                    # Assemble a same-width ASCII name, then patch only its string-table bytes.
                    placeholder = b'_' + b'x' * (len(name) - 1)
                    obj = self.obj('identity', '.subsections_via_symbols\n.text\n' + ''.join(
                        f'.globl {n}\n{n}: ret\n' for n in ['_foo', placeholder.decode(), '_bar']), arch + '-apple-macos11')
                    data = obj.read_bytes()
                    self.assertEqual(data.count(placeholder + b'\0'), 1)
                    obj.write_bytes(data.replace(placeholder + b'\0', name + b'\0'))
                    listing = self.root / 'identity.list'
                    for kind in ['exported', 'unexported']:
                        flags = self.flags(arch, ['-' + kind + '_symbols_list', listing])
                        for requested in [name, b'_foo', name]:
                            listing.write_bytes(b' \t' + requested + b' \t# comment\r\n')
                            expected = {requested} if kind == 'exported' else {name, b'_foo', b'_bar'} - {requested}
                            r, ref = self.link('ld64.lld', [obj], flags, reference=True, output='reference')
                            self.assertEqual(r.returncode, 0, r.stderr)
                            # LLVM 23 truncates its trie edges at 0xff; its external
                            # nlist identities still preserve the requested bytes.
                            self.assertEqual(image(ref)[2 if padding == b"\xff" else 0], expected)
                            out, _ = self.compare('ld64.lld', [obj], flags)
                            self.assertEqual(image(out)[0], expected)

    def test_f97_final_target(self):
        for arch in ['x86_64', 'arm64']:
            other = 'arm64' if arch == 'x86_64' else 'x86_64'
            obj = self.obj('order', '.subsections_via_symbols\n.text\n.globl _foo, _bar\n_foo: ret\n_bar: ret\n', arch + '-apple-macos11')
            listing = self.root / 'order.list'
            base = ['-dylib', '-platform_version', 'macos', '11', '11', '-no_uuid', '-install_name', '/audit']
            for first, second in [('_bar', '_foo'), ('_foo', '_bar')]:
                listing.write_text(f'{other}:{second}\n{other}:{first}\n{arch}:{first}\n{arch}:{second}\n')
                for flags in [['-arch', arch, '-order_file', listing],
                              ['-order_file', listing, '-arch', arch],
                              ['-arch', other, '-order_file', listing, '-arch', arch],
                              ['-order_file', listing]]:
                    ref_flags = flags if '-arch' in flags else [*flags, '-arch', arch]
                    r, ref = self.link('ld64.lld', [obj], [*base, *ref_flags], reference=True, output='reference')
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertLess(image(ref)[1][first.encode()], image(ref)[1][second.encode()])
                    out, _ = self.compare('ld64.lld', [obj], [*base, *flags])
                    self.assertLess(image(out)[1][first.encode()], image(out)[1][second.encode()])


if __name__ == '__main__':
    unittest.main()
