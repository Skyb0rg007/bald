#!/usr/bin/env python3
"""F74: actual long public-name records, hash collisions and retained rewrites."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from script_support import load_script

base = load_script('test-correctness-new-findings.py', 'completion_codeview_msf')
LIMIT = 0xff00 - 15


def bucket(name):
    value, at = 0, 0
    while at + 4 <= len(name):
        value ^= int.from_bytes(name[at:at+4], 'little')
        at += 4
    if at + 2 <= len(name):
        value ^= int.from_bytes(name[at:at+2], 'little')
        at += 2
    if at < len(name): value ^= name[at]
    value |= 0x20202020
    value ^= value >> 11
    return (value ^ (value >> 16)) % 4096


def public_lookup(pdb, executable, names):
    streams = base.streams(pdb)
    dbi = streams[3]
    public_id, record_id = struct.unpack_from('<H', dbi, 16)[0], struct.unpack_from('<H', dbi, 20)[0]
    publics, records = streams[public_id], streams[record_id]
    hash_size, address_size = struct.unpack_from('<II', publics)
    hashes = publics[28:28+hash_size]
    count = struct.unpack_from('<I', hashes, 8)[0] // 8
    offsets = [struct.unpack_from('<I', hashes, 16 + 8*i)[0] - 1 for i in range(count)]
    bitmap = struct.unpack_from('<129I', hashes, 16 + count * 8)
    occupied = [i for i in range(4096) if bitmap[i // 32] & (1 << (i % 32))]
    starts = [struct.unpack_from('<I', hashes, 16 + count * 8 + 516 + 4*i)[0] // 12 for i in range(len(occupied))]
    starts.append(count)
    groups = {key: offsets[starts[i]:starts[i+1]] for i, key in enumerate(occupied)}
    address_map = struct.unpack_from('<' + str(address_size // 4) + 'I', publics, 28 + hash_size)
    assert sorted(address_map) == sorted(offsets)
    pe = executable.read_bytes()
    nt = struct.unpack_from('<I', pe, 60)[0]
    section_count, optional_size = struct.unpack_from('<H', pe, nt+6)[0], struct.unpack_from('<H', pe, nt+20)[0]
    sections = [struct.unpack_from('<4I', pe, nt+24+optional_size+40*i+8) for i in range(section_count)]
    positions = []
    def decode(offset):
        length, kind = struct.unpack_from('<HH', records, offset)
        assert kind == 0x110e and length >= 12 and length + 2 <= 0xff00
        end = offset + length + 2
        assert end <= len(records)
        flags, where, section = struct.unpack_from('<IIH', records, offset+4)
        terminator = records.index(0, offset+14, end)
        name = records[offset+14:terminator]
        assert len(name) <= LIMIT and 1 <= section <= section_count
        virtual_size, rva, raw_size, raw = sections[section-1]
        assert where < virtual_size
        return name, section, where, flags, raw + where
    for offset in address_map:
        name, section, where, flags, raw = decode(offset)
        positions.append((section, where))
    assert positions == sorted(positions)
    result = []
    for name in names:
        found = []
        for offset in groups.get(bucket(name), []):
            stored, section, where, flags, raw = decode(offset)
            if stored == name[:LIMIT]:
                found.append((struct.unpack_from('<I', pe, raw)[0], flags, len(stored)))
        result.append(sorted(found))
    return result


class CodeView(unittest.TestCase):
    def test_f74_long_name_prefix_collisions_survive_public_index_rewrites(self):
        names = [('p' * (LIMIT-1)).encode(), ('p' * LIMIT).encode(), ('p' * LIMIT + 'Z').encode(),
                 ('q' * LIMIT + 'A').encode(), ('q' * LIMIT + 'a').encode(),
                 ('r' * (LIMIT-1) + 'é-tail').encode()]
        self.assertEqual(bucket(names[3]), bucket(names[4]))
        for target in ['x86_64-windows-msvc', 'i686-windows-msvc', 'aarch64-windows-msvc']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-f74-names-') as temporary:
                root = Path(temporary)
                linker = root / 'lld-link'
                linker.symlink_to(base.BINARY)
                routes = []
                for step in [0, 1, 0]:
                    objects = []
                    for module, indices in [('one', range(3)), ('two', range(3, 6))]:
                        entry = '_entry' if target.startswith('i686') else 'entry'
                        source = f'.text\n.globl {entry}\n{entry}:ret\n' if module == 'one' else ''
                        source += '.data\n'
                        for index in indices:
                            name = names[index].decode()
                            source += f'.globl "{name}"\n"{name}":.long {100+index+(step*1000 if module == "one" else 0)}\n'
                        assembly = root / (module + '.s')
                        assembly.write_text(source)
                        obj = assembly.with_suffix('.obj')
                        result = subprocess.run(['clang', '--target=' + target, '-c', assembly, '-o', obj], capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr[:1000])
                        objects.append(str(obj))
                    observed = []
                    for binary, cache in [(base.LLD, 'off'), (str(linker), str(root / 'cache')), (str(linker), 'off')]:
                        destination = root / ('warm' if cache != 'off' else 'reference' if binary == base.LLD else 'fresh')
                        destination.mkdir(exist_ok=True)
                        pdb, image = destination / 'image.pdb', destination / 'image.exe'
                        result = subprocess.run([binary, *(['--no-fork', '--stats'] if binary != base.LLD else []),
                            '/incremental', '/debug:full', *(['/safeseh:no'] if target.startswith('i686') else []), '/entry:entry', '/nodefaultlib', '/subsystem:console', '/opt:noref,noicf',
                            '/out:' + str(image), '/pdb:' + str(pdb), *objects],
                            env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr[:2000])
                        snapshot = public_lookup(pdb, image, names)
                        for index, matches in enumerate(snapshot):
                            self.assertIn(100+index+(step*1000 if index < 3 else 0), [row[0] for row in matches],
                                          (target, step, index, matches))
                        observed.append(snapshot)
                        if cache != 'off':
                            routes.append(result.stderr.decode())
                            print(target, step, result.stderr.decode(), flush=True)
                        decoded = subprocess.run(['llvm-pdbutil', 'dump', '-publics', pdb], capture_output=True, timeout=30)
                        self.assertEqual(decoded.returncode, 0, decoded.stderr[:1000])
                    self.assertEqual(observed[0], observed[1], (target, step))
                    self.assertEqual(observed[1], observed[2], (target, step))
                self.assertTrue(any('patch-link:' in route for route in routes), routes)


if __name__ == '__main__':
    unittest.main()
