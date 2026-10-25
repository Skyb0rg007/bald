#!/usr/bin/env python3
"""F265/F266/F97: byte policies and final-target ordering, cold and retained."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


def symbols(path):
    data = path.read_bytes()
    at, result = 32, {}
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd == 2:
            symoff, count, stroff = struct.unpack_from('<III', data, at + 8)
            for i in range(count):
                name, kind, _, _, value = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
                if not kind & 0xe0 and kind & 14 == 14 and kind & 1:
                    result[data[stroff + name:].split(b'\0', 1)[0]] = value
        at += size
    return {name: value for name, value in result.items() if name != b'__mh_dylib_header'}


def exports(path):
    data = path.read_bytes()
    at, result = 32, set()
    def uleb(pos):
        value, shift = 0, 0
        while True:
            byte = trie[pos]; pos += 1
            value |= (byte & 127) << shift
            if byte < 128: return value, pos
            shift += 7
    def visit(pos, prefix):
        size, pos = uleb(pos)
        if size: result.add(prefix)
        pos += size
        count = trie[pos]; pos += 1
        for _ in range(count):
            end = trie.index(0, pos)
            edge = trie[pos:end]; pos = end + 1
            child, pos = uleb(pos)
            visit(child, prefix + edge)
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd in [0x80000033, 0x80000022]:
            off, length = struct.unpack_from('<II', data, at + (8 if cmd == 0x80000033 else 40))
            if length:
                trie = data[off:off + length]
                visit(0, b'')
        at += size
    return result - {b'__mh_dylib_header'}


class Lists(Audit):
    def flags(self, arch, extra):
        return ['-arch', arch, '-dylib', '-platform_version', 'macos', '11', '11', '-no_uuid', '-install_name', '/audit', *extra]

    def check_policy(self, obj, arch, flags, expected):
        ref, path = self.link('ld64.lld', [obj], self.flags(arch, flags), output='reference', reference=True)
        self.assertEqual(ref.returncode, 0, ref.stderr)
        self.assertEqual(set(symbols(path)), expected)
        # Pinned LLD preserves 0xff in nlist but truncates this trie edge.
        # Keep that reference limitation explicit; Bald must preserve the bytes.
        self.assertEqual(exports(path), {b'_foo'} if expected == {b'_foo\xff'} else expected)
        for _ in range(2):
            path, _ = self.compare('ld64.lld', [obj], self.flags(arch, flags))
            self.assertEqual(set(symbols(path)), expected)
            self.assertEqual(exports(path), expected)

    def test_accumulation(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('input', '.text\n.globl _foo,_bar,_baz\n_foo:ret\n_bar:ret\n_baz:ret\n', arch + '-apple-macos11')
            a, b, empty = [self.root / name for name in ['a', 'b', 'empty']]
            a.write_bytes(b'_foo\n'); b.write_bytes(b'_bar\n'); empty.write_bytes(b'')
            for kind in ['exported', 'unexported']:
                flag, single = '-' + kind + '_symbols_list', '-' + kind + '_symbol'
                expected = {b'_foo', b'_bar'} if kind == 'exported' else {b'_baz'}
                for requests in [[flag,a,flag,b], [flag,b,flag,a], [single,'_foo',flag,b], [flag,a,single,'_bar']]:
                    self.check_policy(obj, arch, [*requests,flag,empty], expected)
                a.write_bytes(b'_baz\n')
                self.check_policy(obj, arch, [flag,a,flag,b], {b'_baz',b'_bar'} if kind == 'exported' else {b'_foo'})
                a.write_bytes(b'_foo\n')

    def test_byte_names(self):
        for arch in ['arm64', 'x86_64']:
            for name in [b'_foo\xff', '_foo\u00a0'.encode(), '\u00a0_foo'.encode(), '_foo\u2003'.encode(), '_foo\u0085'.encode(), b'_foo']:
                source = self.root / 'bytes.s'
                source.write_bytes(b'.text\n.globl "' + name + b'", _other\n"' + name + b'":ret\n_other:ret\n')
                obj = self.root / 'bytes.o'
                self.checked(['clang','-target',arch + '-apple-macos11','-c',source,'-o',obj])
                names = self.root / 'names'
                for kind in ['exported','unexported']:
                    flag = '-' + kind + '_symbols_list'
                    for selected in [name,b'_other',name]:
                        names.write_bytes(b' \t' + selected + b' \t# comment\r\n')
                        expected = {selected} if kind == 'exported' else {name,b'_other'} - {selected}
                        self.check_policy(obj, arch, [flag,names], expected)

    def test_final_target_order(self):
        for arch, alias in [('arm64','arm64e'),('x86_64','x86_64h')]:
            other = 'x86_64' if arch == 'arm64' else 'arm64'
            obj = self.obj('atoms', '.subsections_via_symbols\n.text\n.globl _foo,_bar\n_foo:nop\nret\n_bar:nop\nnop\nret\n', arch + '-apple-macos11')
            names = self.root / 'order'
            for first, second in [('_bar','_foo'),('_foo','_bar')]:
                names.write_text(f'{other}:{second}\n{other}:{first}\n{arch}:{first}\n{arch}:{second}\n')
                for extra in [['-arch',arch,'-order_file',names], ['-order_file',names,'-arch',arch], ['-arch',other,'-order_file',names,'-arch',arch], ['-order_file',names]]:
                    for reference in [True,False]:
                        flags = self.flags(arch,extra)
                        if not reference and '-arch' not in extra: flags = flags[2:]
                        result, path = self.link('ld64.lld',[obj],flags, reference=reference, output='reference' if reference else 'out', warm=not reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        values = symbols(path)
                        self.assertLess(values[first.encode()],values[second.encode()])
                    path, _ = self.compare('ld64.lld',[obj],self.flags(arch,extra))
                    values = symbols(path)
                    self.assertLess(values[first.encode()],values[second.encode()])


if __name__ == '__main__':
    unittest.main()
