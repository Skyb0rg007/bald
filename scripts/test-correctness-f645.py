#!/usr/bin/env python3
"""CodeView/PDB identity follows image policy and incremental object edits."""
from pathlib import Path
import struct
import sys
import unittest
import uuid

from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


def guid(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    opt = pe+24
    size = struct.unpack_from('<H', data, pe+20)[0]
    count = struct.unpack_from('<H', data, pe+6)[0]
    wide = struct.unpack_from('<H', data, opt)[0] == 0x20b
    address, extent = struct.unpack_from('<II', data, opt+(112 if wide else 96)+6*8)
    rows = [struct.unpack_from('<8sIIII', data, opt+size+i*40) for i in range(count)]
    def offset(rva):
        return next(at+rva-start for _, virtual, start, raw, at in rows if start <= rva < start+max(virtual, raw))
    directory = offset(address)
    for at in range(directory, directory+extent, 28):
        kind, length, _, raw = struct.unpack_from('<IIII', data, at+12)
        if kind == 2 and length >= 24 and data[raw:raw+4] == b'RSDS':
            return data[raw+4:raw+20]
    raise AssertionError('no RSDS CodeView GUID')


class Identity(Audit):
    def object(self, value=7):
        source = self.root/'input.c'
        source.write_text(f'__declspec(noinline) int f(void){{return {value};}} __declspec(noinline) int g(void){{return {value};}}')
        obj = self.root/'input.obj'
        self.checked(['clang', '--target=x86_64-windows-msvc', '-g', '-gcodeview', '-ffunction-sections', '-O1', '-c', source, '-o', obj])
        return obj

    def test_image_and_pdb_guid_change_with_layout_policy(self):
        obj = self.object()
        order = self.root/'order.txt'
        order.write_text('g\nf\n')
        variants = [[], ['/opt:icf'], ['/base:0x200000000'], ['/export:f'], ['/align:8192'], [f'/order:@{order}']]
        flags = ['/dll', '/noentry', '/nodefaultlib', '/debug', '/Brepro', '/pdb:out.pdb', '/pdbaltpath:out.pdb']
        for reference in [True, False]:
            identities = []
            for options in variants:
                result, image = self.link('lld-link', [obj], [*flags, *options], output='out.dll', reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                identity = guid(image)
                summary = self.checked(['llvm-pdbutil', 'dump', '-summary', self.root/'out.pdb']).decode()
                self.assertIn(str(uuid.UUID(bytes_le=identity)).upper(), summary.upper())
                again, repeated = self.link('lld-link', [obj], [*flags, *options], output='out.dll', reference=reference)
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual(guid(repeated), identity)
                identities.append(identity)
            self.assertEqual(len(set(identities)), len(variants), reference)

    def test_gnu_build_id_tracks_alignment(self):
        obj = self.object()
        for reference in [True, False]:
            identities = []
            for alignment in [4096, 8192]:
                flags = ['-m', 'i386pep', '--shared', '--build-id', f'--section-alignment={alignment}']
                image = self.root/'gnu.dll'
                if reference:
                    self.checked(['x86_64-w64-mingw32-ld', *flags, obj, '-o', image])
                else:
                    result, image = self.link('bald', [obj], flags, output='gnu.dll')
                    self.assertEqual(result.returncode, 0, result.stderr)
                identities.append(guid(image))
            self.assertNotEqual(*identities)

    def test_incremental_guid_matches_fresh_after_edit(self):
        flags = ['/dll', '/noentry', '/nodefaultlib', '/build-id', '/Brepro', '/incremental']
        identities = []
        for value in [7, 8]:
            obj = self.object(value)
            warm, image = self.link('lld-link', [obj], flags, output='patched.dll', warm=True)
            self.assertEqual(warm.returncode, 0, warm.stderr)
            identity = guid(image)
            identities.append(identity)
            full, image = self.link('lld-link', [obj], flags, output='patched.dll')
            self.assertEqual(full.returncode, 0, full.stderr)
            self.assertEqual(guid(image), identity)
        self.assertNotEqual(*identities)

    def test_incremental_pdb_stays_matched_after_edit(self):
        flags = ['/dll', '/noentry', '/nodefaultlib', '/debug', '/Brepro',
                 '/pdb:patched.pdb', '/pdbaltpath:patched.pdb']
        identities = []
        for value in [7, 8, 9]:
            obj = self.object(value)
            result, image = self.link('lld-link', [obj], flags, output='patched.dll', warm=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            identity = guid(image)
            identities.append(identity)
            summary = self.checked(['llvm-pdbutil', 'dump', '-summary', self.root/'patched.pdb']).decode()
            self.assertIn(str(uuid.UUID(bytes_le=identity)).upper(), summary.upper())
            repeated, image = self.link('lld-link', [obj], flags, output='patched.dll', warm=True)
            self.assertEqual(repeated.returncode, 0, repeated.stderr)
            self.assertEqual(guid(image), identity)
        self.assertEqual(len(set(identities)), len(identities))


if __name__ == '__main__':
    unittest.main()
