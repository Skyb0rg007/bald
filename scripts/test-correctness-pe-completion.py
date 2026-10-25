#!/usr/bin/env python3
"""Independent PE table/coordinate checks for the F36--F74 completion audit."""
from pathlib import Path
import struct
import sys
import unittest
import xml.etree.ElementTree as ET
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


def image(path):
    data = path.read_bytes()
    nt = struct.unpack_from('<I', data, 60)[0]
    count, optional_size = struct.unpack_from('<H', data, nt + 6)[0], struct.unpack_from('<H', data, nt + 20)[0]
    opt = nt + 24
    wide = struct.unpack_from('<H', data, opt)[0] == 0x20b
    directories = [struct.unpack_from('<II', data, opt + (112 if wide else 96) + 8 * i) for i in range(16)]
    rows = []
    for i in range(count):
        at = opt + optional_size + 40 * i
        name = data[at:at+8].split(b'\0',1)[0].decode()
        virtual_size, rva, raw_size, raw = struct.unpack_from('<4I', data, at + 8)
        assert raw + raw_size <= len(data)
        rows.append((name, rva, virtual_size, raw, raw_size))
    def offset(rva, size=1):
        for _, start, virtual, raw, extent in rows:
            if start <= rva and rva + size <= start + extent:
                return raw + rva - start
        raise AssertionError(('RVA has no initialized backing', hex(rva), size, rows))
    return data, directories, rows, offset


def resources(path):
    data, directories, rows, offset = image(path)
    rva, extent = directories[2]
    if rva == 0:
        return {}
    root = offset(rva, extent)
    result, seen = {}, set()
    def walk(relative, keys):
        assert relative not in seen
        seen.add(relative)
        at = root + relative
        named, ids = struct.unpack_from('<HH', data, at + 12)
        for i in range(named + ids):
            name, target = struct.unpack_from('<II', data, at + 16 + 8 * i)
            if name & 0x80000000:
                where = root + (name & 0x7fffffff)
                length = struct.unpack_from('<H', data, where)[0]
                name = data[where+2:where+2+length*2].decode('utf-16le')
            if target & 0x80000000:
                walk(target & 0x7fffffff, (*keys, name))
            else:
                assert len(keys) == 2
                address, size, codepage, reserved = struct.unpack_from('<4I', data, root + target)
                assert reserved == 0
                begin = offset(address, size)
                result[(*keys, name)] = (codepage, data[begin:begin+size])
    walk(0, ())
    return result


def resource_object(path, payload, malformed=None):
    # Two language keys use distinct data entries pointing at the same bytes.
    tree = bytearray(112 + len(payload))
    def u32(at, value): struct.pack_into('<I', tree, at, value)
    for at, entries in [(0, [(10, 0x80000018)]), (24, [(1, 0x80000030)]),
                        (48, [(0x409, 80), (0x411, 96)])]:
        struct.pack_into('<H', tree, at + 14, len(entries))
        for i, (key, target) in enumerate(entries):
            struct.pack_into('<II', tree, at + 16 + 8*i, key, target)
    for at in [80, 96]:
        struct.pack_into('<4I', tree, at, 112, len(payload), 65001, 0)
    tree[112:] = payload
    if malformed == 'cycle': u32(20, 0x80000000)
    if malformed == 'cross-level': u32(44, 0x80000018)
    if malformed == 'shared-dir':
        struct.pack_into('<H', tree, 14, 2)
        struct.pack_into('<II', tree, 24, 11, 0x80000018)
    if malformed == 'name': u32(16, 0x80000000 | (len(tree)-1))
    if malformed == 'leaf-size': u32(84, 0xffffffff)
    if malformed == 'leaf-symbol': bad_symbol = 1
    else: bad_symbol = 0
    raw, reloc = 60, 60 + len(tree)
    symbols = reloc + 20
    data = bytearray(symbols + 22)
    struct.pack_into('<HHIIIHH', data, 0, 0x8664, 1, 0, symbols, 1, 0, 0)
    data[20:25] = b'.rsrc'
    struct.pack_into('<IIIIIIHHI', data, 28, 0, 0, len(tree), raw, reloc, 0, 2, 0, 0x40000040)
    data[raw:reloc] = tree
    for i, at in enumerate([80, 96]): struct.pack_into('<IIH', data, reloc + 10*i, at, bad_symbol, 3)
    data[symbols:symbols+5] = b'.rsrc'
    struct.pack_into('<IhHBB', data, symbols + 8, 0, 1, 0, 3, 0)
    struct.pack_into('<I', data, symbols + 18, 4)
    path.write_bytes(data)
    return path


class PeContracts(Audit):
    def test_f58_shared_payloads_manifest_and_edited_resources(self):
        entry = self.obj('entry', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        for manifest in [False, True]:
            flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
                     *(['/manifest:embed', '/lldmingw'] if manifest else ['/manifest:no'])]
            for value in [b'first!', b'second', b'first!']:
                resource = resource_object(self.root / 'resource.obj', value)
                result, ref = self.link('lld-link', [entry, resource], flags, reference=True, output='reference.exe')
                self.assertEqual(result.returncode, 0, result.stderr)
                output, _ = self.compare('lld-link', [entry, resource], flags)
                actual = resources(output)
                expected = resources(ref)
                self.assertEqual(actual.keys(), expected.keys())
                for key, (codepage, data) in actual.items():
                    if key[0] == 24:
                        def xml(node):
                            return node.tag, sorted(node.attrib.items()), [xml(child) for child in node]
                        self.assertEqual(xml(ET.fromstring(data)), xml(ET.fromstring(expected[key][1])))
                    else:
                        self.assertEqual(data, expected[key][1])
                        # LLD's merge resets resource-object codepages to 0;
                        # Bald preserves the original declared payload encoding.
                        self.assertEqual(expected[key][0], 0 if manifest else codepage)
                for language in [0x409, 0x411]:
                    self.assertEqual(actual[10, 1, language], (65001, value))
                if manifest: self.assertTrue(any(key[0] == 24 for key in actual))

    def test_f58_duplicate_key_policy_keeps_the_first_payload(self):
        entry = self.obj('entry', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        a = resource_object(self.root / 'a.obj', b'first!')
        b = resource_object(self.root / 'b.obj', b'second')
        flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/lldmingw', '/timestamp:0']
        for objects in [[entry, a, b], [entry, b, a]]:
            for force in [False, True]:
                options = [*flags, *(['/force:multipleres'] if force else [])]
                reference, ref = self.link('lld-link', objects, options, reference=True, output='reference.exe')
                self.assertEqual(reference.returncode == 0, force, reference.stderr)
                output, _ = self.compare('lld-link', objects, options, success=force)
                if force:
                    actual, expected = resources(output), resources(ref)
                    self.assertEqual({key: row[1] for key, row in actual.items()},
                                     {key: row[1] for key, row in expected.items()})

    def test_f58_invalid_graphs_and_leaf_ownership_fail_boundedly(self):
        entry = self.obj('entry', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        for kind in ['cycle', 'cross-level', 'shared-dir', 'name', 'leaf-size', 'leaf-symbol']:
            obj = resource_object(self.root / 'bad.obj', b'payload', kind)
            result, _ = self.link('lld-link', [entry, obj], ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/manifest:embed', '/lldmingw'])
            self.assertNotEqual(result.returncode, 0, kind)
            self.assertNotIn(b'panicked', result.stderr)


if __name__ == '__main__':
    unittest.main()
