#!/usr/bin/env python3
"""F338/F342/F343/F358: native paths and YAML document ownership, cold and retained."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


def yaml_document(arch, name, symbols=(), edges=()):
    text = f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {name}\n'
    if symbols:
        text += f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {", ".join(symbols)} ]\n'
    if edges:
        text += f'reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ {", ".join(edges)} ]\n'
    return text


class Siblings(Audit):
    def flags(self, arch):
        return ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13',
                '-install_name', '/consumer', '-client_name', 'Allowed', '-no_uuid']

    def check_stub(self, arch, obj, text, expected):
        path = self.root / 'provider.tbd'
        path.write_text(text+"...\n")
        reference, _ = self.link('ld64.lld', [obj, path], self.flags(arch),
                                 output='reference', reference=True)
        self.assertEqual(reference.returncode == 0, expected, reference.stderr.decode(errors='replace'))
        self.compare('ld64.lld', [obj, path], self.flags(arch), success=expected)

    def test_yaml_reexports_need_root_reachability_and_follow_transitive_edges(self):
        for arch in ['arm64', 'x86_64']:
            for external in [False, True]:
                symbol = '_foo' if external else '_bar'
                obj = self.obj('main', f'.data\n.globl _root\n_root: .quad {symbol}\n', arch+'-apple-macos11')
                for reachable in [False, True]:
                    for reverse in [False, True]:
                        with self.subTest(arch=arch, external=external, reachable=reachable, reverse=reverse):
                            root = yaml_document(arch, '/root', ['_foo'], ['/child'] if reachable else [])
                            child = yaml_document(arch, '/child', edges=['/sibling'])
                            sibling = yaml_document(arch, '/sibling', ['_bar'],
                                                    [str(self.root/'absent.dylib')]*external)
                            children = [child, sibling]
                            if reverse:
                                children.reverse()
                            self.check_stub(arch, obj, root+''.join(children), not reachable if external else reachable)

    def test_yaml_clients_ignore_empty_targets_and_keep_nonempty_foreign_policy(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch+'-apple-macos11')
            for properties in [False, True]:
                for clients, expected in [
                    ('  - targets: []\n    clients: [ Other ]\n', True),
                    ('  - targets: []\n    clients: [ Allowed ]\n  - targets: [ arm64-ios ]\n    clients: [ Other ]\n', False),
                    ('  - targets: [ arm64-ios ]\n    clients: [ Allowed ]\n', True),
                    ('  - targets: [ arm64-ios ]\n    clients: [ Other ]\n', False),
                ]:
                    with self.subTest(arch=arch, properties=properties, clients=clients):
                        text = yaml_document(arch, '/root', ['_foo']) + 'allowable-clients:\n'+clients
                        if properties:
                            text = text.replace('install-name: /root', 'install-name: &root /root')
                        self.check_stub(arch, obj, text, expected)

    @unittest.skipUnless(os.name == 'posix', 'native Unix filename bytes')
    def test_thin_archive_native_parent_and_member_edits_defeat_replacement_decoys(self):
        for arch in ['arm64', 'x86_64']:
            main = self.obj('main', '.data\n.globl _root\n_root: .quad _answer\n', arch+'-apple-macos11')
            raw = self.root / os.fsdecode(b'd\xff')
            decoy = self.root / 'd\ufffd'
            raw.mkdir(exist_ok=True)
            decoy.mkdir(exist_ok=True)
            archive = raw / 'libt.a'
            def member(folder, value):
                source = folder/'m.s'
                source.write_text(f'.data\n.globl _answer\n_answer: .quad {value}\n')
                self.checked(['clang', '-target', arch+'-apple-macos11', '-c', source, '-o', folder/'m.o'])
            member(raw, 7)
            member(decoy, 99)
            result = subprocess.run(['llvm-ar', 'crsT', 'libt.a', 'm.o'], cwd=raw, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for value in [7, 13, 21]:
                member(raw, value)
                for reference in [True, False]:
                    if reference:
                        result, image = self.link('ld64.lld', [main, archive], self.flags(arch),
                                                  output='reference', reference=True)
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    else:
                        image, _ = self.compare('ld64.lld', [main, archive], self.flags(arch))
                    view = macho(image)
                    address = view['symbols']['_answer'][3]
                    section = view['sections'][('__DATA', '__data')]
                    self.assertEqual(struct.unpack_from('<Q', section[3], address-section[0])[0], value)

    @unittest.skipUnless(os.name == 'posix', 'native Unix filename bytes')
    def test_autolink_deduplication_distinguishes_raw_and_replacement_paths(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.linker_option "-lX"\n.data\n.globl _root\n_root: .quad _other\n', arch+'-apple-macos11')
            first = self.obj('real', '.data\n.globl _real\n_real: .quad 7\n', arch+'-apple-macos11')
            other = self.obj('other', '.data\n.globl _other\n_other: .quad 9\n', arch+'-apple-macos11')
            raw, decoy = self.root/os.fsdecode(b'd\xff'), self.root/'d\ufffd'
            raw.mkdir(exist_ok=True)
            decoy.mkdir(exist_ok=True)
            self.checked(['llvm-ar', 'crs', raw/'libX.a', first])
            self.checked(['llvm-ar', 'crs', decoy/'libX.a', other])
            flags = [*self.flags(arch), '-L', decoy]
            result, image = self.link('ld64.lld', [obj, raw/'libX.a'], flags,
                                      output='reference', reference=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            image, _ = self.compare('ld64.lld', [obj, raw/'libX.a'], flags)
            self.assertIn('_other', macho(image)['symbols'])

    @unittest.skipUnless(os.name == 'posix', 'native Unix filename bytes')
    def test_dependency_records_distinguish_native_and_replacement_names(self):
        for arch in ['arm64', 'x86_64']:
            first = self.obj('a', '.data\n.globl _root\n_root: .quad 7\n', arch+'-apple-macos11')
            second = self.obj('b', '.data\n.globl _helper\n_helper: .quad 9\n', arch+'-apple-macos11')
            raw, decoy = self.root/os.fsdecode(b'a\xff.o'), self.root/'a\ufffd.o'
            raw.write_bytes(first.read_bytes())
            decoy.write_bytes(second.read_bytes())
            ledger = self.root/'dependencies'
            for reference in [True, False]:
                result, _ = self.link('ld64.lld', [raw, decoy],
                    [*self.flags(arch), '-dependency_info', ledger], output='out-é', reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                records = ledger.read_bytes().split(b'\0')
                for path in [raw, decoy]:
                    self.assertIn(b'\x10'+os.fsencode(path), records)
                self.assertIn(b'\x40'+os.fsencode(self.root/'out-é'), records)


if __name__ == '__main__':
    unittest.main()
