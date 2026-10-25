#!/usr/bin/env python3
"""F37 reachable PDB ownership across data/TLS/static/removal histories."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from script_support import load_script
from correctness_pdb_types import global_data_signatures

base = load_script('test-correctness-new-findings.py', 'f37_msf')


def records(data):
    at = 0
    while at < len(data):
        length, kind = struct.unpack_from('<HH', data, at)
        end = at + length + 2
        assert length >= 2 and end <= len(data)
        yield at, kind, data[at:end]
        at = end
    assert at == len(data)


def ownership(pdb, image):
    streams = base.streams(pdb)
    dbi = streams[3]
    gsi_id, record_id = (struct.unpack_from('<H', dbi, at)[0] for at in [12, 20])
    gsi, symbols = streams[gsi_id], streams[record_id]
    entry_bytes = struct.unpack_from('<I', gsi, 8)[0]
    assert entry_bytes % 8 == 0
    reachable = [struct.unpack_from('<I', gsi, at)[0] - 1
                 for at in range(16, 16 + entry_bytes, 8)]
    boundaries = {at: (kind, record) for at, kind, record in records(symbols)}
    output = []
    tpi_end = struct.unpack_from('<I', streams[2], 12)[0]
    pe = image.read_bytes()
    pe_at = struct.unpack_from('<I', pe, 60)[0]
    sections = struct.unpack_from('<H', pe, pe_at + 6)[0]
    optional_size = struct.unpack_from('<H', pe, pe_at + 20)[0]
    section_start = pe_at + 24 + optional_size

    def inspect(kind, record, owner):
        if kind in [0x1107, 0x1108]:
            type_id = struct.unpack_from('<I', record, 4)[0]
            assert type_id < 0x1000 or 0x1000 <= type_id < tpi_end
            name_at = 8
            if kind == 0x1107:
                leaf = struct.unpack_from('<H', record, 8)[0]
                name_at = 10 + ({0x8000: 1, 0x8001: 2, 0x8002: 2, 0x8003: 4, 0x8004: 4}.get(leaf, 0))
                assert leaf < 0x8000 or leaf in [0x8000, 0x8001, 0x8002, 0x8003, 0x8004]
            decoded_name = record[name_at:record.index(0, name_at)].decode()
            row = (owner, kind, decoded_name)
            if kind == 0x1107:
                value = leaf if leaf < 0x8000 else int.from_bytes(
                    record[10:name_at], 'little', signed=leaf in [0x8000, 0x8001, 0x8003])
                row += (value,)
            output.append(row)
            return
        if kind not in [0x110c, 0x110d, 0x1112, 0x1113]:
            return
        type_id, offset, section = struct.unpack_from('<IIH', record, 4)
        assert type_id < 0x1000 or 0x1000 <= type_id < tpi_end
        assert 1 <= section <= sections
        size = struct.unpack_from('<I', pe, section_start + 40 * (section - 1) + 8)[0]
        assert offset < size
        name = record[14:record.index(0, 14)].decode()
        output.append((owner, kind, name))

    for at in reachable:
        assert at in boundaries
        inspect(*boundaries[at], 'global')
    modules = {}
    at, end = 64, 64 + struct.unpack_from('<I', dbi, 24)[0]
    module_index = 0
    while at < end:
        module_index += 1
        stream, size = struct.unpack_from('<HI', dbi, at + 34)
        if stream != 0xffff and size:
            module = streams[stream]
            assert size <= len(module) and struct.unpack_from('<I', module)[0] == 4
            module_records = {offset + 4: (kind, record)
                              for offset, kind, record in records(module[4:size])}
            modules[module_index] = module_records
            for offset, (kind, record) in module_records.items():
                inspect(kind, record, 'module')
                if kind in [0x110f, 0x1110, 0x1103, 0x114d]:
                    parent, scope_end = struct.unpack_from('<II', record, 4)
                    assert parent == 0 or parent in module_records
                    assert scope_end > offset and scope_end in module_records
                    assert module_records[scope_end][0] in [6, 0x114e, 0x114f]
        first = dbi.index(0, at + 64) + 1
        at = (dbi.index(0, first) + 4) & ~3
    assert at == end
    for offset in reachable:
        kind, record = boundaries[offset]
        if kind in [0x1125, 0x1127]:
            symbol_offset, module_index = struct.unpack_from('<IH', record, 8)
            assert modules[module_index][symbol_offset][0] in [0x110f, 0x1110]
    # Equivalent module type records may retain distinct historical type IDs.
    # Preserve strict multiplicity for data; compare UDT lookup semantics as a set.
    data = [row for row in output if row[1] != 0x1108]
    types = set(row for row in output if row[1] == 0x1108)
    return sorted(data + list(types))


class Ownership(unittest.TestCase):
    def test_f37_shared_type_graphs_change_across_serialized_restarts(self):
        for target in ['x86_64-windows-msvc', 'i686-windows-msvc', 'aarch64-windows-msvc']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-f37-types-') as tmp:
                root = Path(tmp)
                linker = root / 'lld-link'
                linker.symlink_to(base.BINARY)
                routes = []
                for step, (member, wanted) in enumerate([
                    ('int member', ('primitive', 0x74)), ('long long member', ('primitive', 0x13)),
                    ('double member', ('primitive', 0x41)), ('long long member[3]', ('array', 24, ('primitive', 0x13))),
                    ('int member', ('primitive', 0x74)), ('int member', ('primitive', 0x74))]):
                    declaration = 'struct Shared { ' + member + '; Shared *next; struct Nested { unsigned pad; } nested; };\n'
                    objects = []
                    for name, body in [('edit', 'Shared subject; extern "C" int entry(){return sizeof(Shared)+subject.nested.pad;}'),
                                       ('other', 'Shared stable; extern "C" int helper(){return sizeof(Shared)+stable.nested.pad;}')]:
                        source = root / (name + '.cpp')
                        source.write_text(declaration + body)
                        obj = source.with_suffix('.obj')
                        result = subprocess.run(['clang', '--target=' + target, '-g', '-gcodeview', '-O0', '-c', source, '-o', obj],
                                                capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        objects.append(str(obj))
                    observed = []
                    for binary, cache in [(base.LLD, 'off'), (str(linker), str(root / 'cache')), (str(linker), 'off')]:
                        destination = root / ('warm' if cache != 'off' else 'reference' if binary == base.LLD else 'fresh')
                        destination.mkdir(exist_ok=True)
                        image, pdb = destination / 'image.exe', destination / 'image.pdb'
                        result = subprocess.run([binary, *(['--no-fork', '--stats'] if binary != base.LLD else []), '/incremental',
                            '/entry:entry', '/nodefaultlib', '/subsystem:console', '/debug:full', '/opt:noref,noicf',
                            '/pdb:' + str(pdb), '/out:' + str(image), *objects],
                            env=dict(os.environ, BALD_CACHE=cache), capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        ownership(pdb, image)
                        graph = global_data_signatures(base.streams(pdb), ['subject', 'stable'])
                        self.assertEqual(graph['subject'], graph['stable'])
                        fields = graph['subject'][3]
                        member_type = next(field[3] for field in fields if field[1] == 'member')
                        self.assertEqual(member_type, wanted, (target, step, graph))
                        observed.append(graph)
                        if cache != 'off':
                            routes.append(result.stderr.decode())
                            print(target, step, result.stderr.decode(), flush=True)
                        decoded = subprocess.run(['llvm-pdbutil', 'dump', '-types', '-ids', pdb], capture_output=True, timeout=30)
                        self.assertEqual(decoded.returncode, 0, decoded.stderr)
                    self.assertEqual(observed[0], observed[1], (target, step))
                    self.assertEqual(observed[1], observed[2], (target, step))
                self.assertTrue(any('patch-link:' in route for route in routes), routes)

    def test_data_tls_static_rename_and_removal_after_retained_links(self):
        for target in ['x86_64-windows-msvc', 'i686-windows-msvc', 'aarch64-windows-msvc']:
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix='bald-f37-') as tmp:
                root = Path(tmp)
                linker = root / 'lld-link'
                linker.symlink_to(base.BINARY)
                image, pdb = root / 'image.exe', root / 'image.pdb'
                source = root / 'edit.cpp'
                history = [('data', 'subject'), ('tls', 'subject'), ('static', 'subject'),
                           ('data', 'renamed'), ('none', None), ('data', 'subject')]
                routes = []
                for step, (mode, name) in enumerate(history):
                    declaration = '' if mode == 'none' else (
                        ('__declspec(thread) ' if mode == 'tls' else 'static ' if mode == 'static' else '') +
                        (f'int {name};\n' if step in [0, 5] else f'struct Shared {name};\n'))
                    source.write_text('struct Shared { int member; };\nusing SharedAlias = Shared;\nstatic int twin;\n' + declaration +
                                      f'constexpr int file_constant = {step + 7};\n' +
                                      'extern "C" int entry(void) { struct Nested { int member; }; '
                                      'constexpr int nested_constant = 3; '
                                      'Nested local = {nested_constant}; return twin + file_constant + local.member + ' +
                                      (name + '.member' if mode == 'static' else '0') + '; }\n')
                    other = root / 'other.cpp'
                    other.write_text('struct Shared { int member; };\nstruct Shared stable;\n'
                                     'static int twin;\nextern "C" int helper(void) { return twin; }\n')
                    objects = []
                    for path in [source, other]:
                        obj = path.with_suffix('.obj')
                        result = subprocess.run(['clang', f'--target={target}', '-g', '-gcodeview',
                                                 '-O0', '-c', path, '-o', obj], capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        objects.append(str(obj))
                    observed = []
                    for binary, cache in [(base.LLD, 'off'), (str(linker), str(root / 'cache')),
                                          (str(linker), 'off')]:
                        destination = root / ('warm' if cache != 'off' else 'reference' if binary == base.LLD else 'fresh')
                        destination.mkdir(exist_ok=True)
                        image, pdb = destination / 'image.exe', destination / 'image.pdb'
                        extra = ['/time'] if binary != base.LLD else []
                        result = subprocess.run([binary, *extra, '/entry:entry', '/subsystem:console',
                                                 '/nodefaultlib', '/debug:full', '/opt:noref,noicf',
                                                 '/incremental', '/pdb:' + str(pdb), '/out:' + str(image),
                                                 *objects], env=dict(os.environ, BALD_CACHE=cache),
                                                capture_output=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        if cache != 'off':
                            route = result.stderr.decode(errors='replace')
                            routes.append(route)
                            print(target, step, route, flush=True)
                        snapshot = ownership(pdb, image)
                        observed.append(snapshot)
                        wanted = [] if mode == 'none' else [
                            ('module' if mode == 'static' else 'global',
                             0x1113 if mode == 'tls' else 0x110c if mode == 'static' else 0x110d, name)]
                        if mode == 'static':
                            wanted.insert(0, ('global', 0x110c, name))
                        self.assertEqual([row for row in snapshot if row[2] in ['subject', 'renamed']], wanted)
                        self.assertIn(('global', 0x110d, 'stable'), snapshot)
                        self.assertIn(('global', 0x1107, 'file_constant', step + 7), snapshot)
                        self.assertIn(('module', 0x1108, 'entry::Nested'), snapshot)
                        self.assertNotIn(('global', 0x1108, 'entry::Nested'), snapshot)
                        self.assertEqual(snapshot.count(('global', 0x110c, 'twin')), 2)
                        self.assertEqual(snapshot.count(('module', 0x110c, 'twin')), 2)
                    self.assertEqual(observed[0], observed[1], (target, step))
                    self.assertEqual(observed[1], observed[2], (target, step))
                self.assertTrue(any('patch-link:' in route for route in routes), routes)


if __name__ == '__main__':
    unittest.main()
