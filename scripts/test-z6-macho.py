#!/usr/bin/env python3
"""Z6 Mach-O regressions against the pinned LLD; no Apple SDK required."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = reference_lld('ld64.lld')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.commands = {}
        self.symbols = {}
        self.stabs = []
        self.sections = {}
        self.segments = {}
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', self.data, at)
            self.commands.setdefault(cmd, []).append(self.data[at:at + size])
            if cmd == 0x19:
                name = self.data[at + 8:at + 24].rstrip(b'\0').decode()
                self.segments[name] = struct.unpack_from('<ii', self.data, at + 56)
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + i * 80
                    sect = self.data[s:s + 16].rstrip(b'\0').decode()
                    self.sections[name, sect] = struct.unpack_from('<QQI', self.data, s + 32)
            if cmd == 2:
                off, count, strings = struct.unpack_from('<III', self.data, at + 8)
                for i in range(count):
                    n, kind, section, desc, value = struct.unpack_from('<IBBHQ', self.data, off + i * 16)
                    start = strings + n
                    name = self.data[start:self.data.index(0, start)].decode()
                    if kind & 0xe0:
                        self.stabs.append((name, kind, section, value))
                    else:
                        self.symbols[name] = value
            at += size


class Z6(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-z6-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.serial = 0

    def run_tool(self, *args):
        return subprocess.run(list(map(str, args)), capture_output=True, text=True,
                              env=dict(os.environ, BALD_CACHE='0'), timeout=120)

    def tool(self, *args):
        out = self.run_tool(*args)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def cc(self, source, arch='arm64', flags=(), suffix='s'):
        self.serial += 1
        path = self.root / f'input{self.serial}.{suffix}'
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool('clang', '-target', arch + '-apple-macos11', *flags, '-c', path, '-o', obj)
        return obj

    def stub(self, body='', targets='arm64-macos, x86_64-macos'):
        self.serial += 1
        path = self.root / f'lib{self.serial}.tbd'
        path.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ ' + targets + ' ]\n'
                        'install-name: /usr/lib/libZ6.dylib\n' + body + '...\n')
        return path

    def link(self, inputs, flags=(), arch='arm64', reference=False, success=True):
        self.serial += 1
        path = self.root / f'output{self.serial}'
        driver = [LLD] if reference else [BALD, '--no-fork', '--threads=1']
        out = self.run_tool(*driver, '-arch', arch, '-platform_version', 'macos', '13', '13',
                            *flags, *inputs, '-o', path)
        self.assertEqual(out.returncode == 0, success, out.stderr)
        return (Image(path) if success else None), out.stderr

    def both(self, inputs, flags=(), **kwargs):
        return [self.link(inputs, flags, reference=ref, **kwargs)[0] for ref in (False, True)]

    def test_default_dynamic_entry(self):
        for arch in ('arm64', 'x86_64'):
            obj = self.cc('.text\n.globl _main, __start\n_main: ret\n__start: ret\n.subsections_via_symbols\n', arch)
            for image in self.both([obj, self.stub()], ['-dead_strip'], arch=arch):
                self.assertIn('_main', image.symbols)
                self.assertNotIn('__start', image.symbols)
                entry = struct.unpack_from('<Q', image.commands[0x80000028][0], 8)[0]
                addr, _, offset = image.sections['__TEXT', '__text']
                self.assertEqual(entry, image.symbols['_main'] - addr + offset)
            missing = self.cc('.text\n.globl __start\n__start: ret\n', arch)
            for ref in (False, True): self.link([missing, self.stub()], arch=arch, reference=ref, success=False)

    def test_default_static_entry(self):
        obj = self.cc('.text\n.globl start, _main, __start\nstart: ret\n_main: ret\n__start: ret\n.subsections_via_symbols\n')
        image, _ = self.link([obj], ['-static', '-dead_strip'])
        self.assertIn('start', image.symbols)
        self.assertNotIn('_main', image.symbols)
        self.assertNotIn('__start', image.symbols)
        missing = self.cc('.text\n.globl _start\n_start: ret\n')
        self.link([missing], ['-static'], success=False)

    def test_no_entry_roots_in_dylibs_and_bundles(self):
        obj = self.cc('.text\n.globl _main, __start, _api\n_main: ret\n__start: ret\n_api: ret\n.subsections_via_symbols\n')
        for mode in ('-dylib', '-bundle'):
            for image in self.both([obj], [mode, '-dead_strip', '-exported_symbol', '_api']):
                self.assertIn('_api', image.symbols)
                self.assertNotIn('_main', image.symbols)
                self.assertNotIn('__start', image.symbols)

    def test_undefined_roots_obey_treatment(self):
        obj = self.cc('.text\n.globl _api\n_api: ret\n')
        for treatment in ('dynamic_lookup', 'warning', 'suppress'):
            for ref in (False, True):
                image, log = self.link([obj], ['-dylib', '-flat_namespace', '-undefined', treatment, '-u', '_missing'], reference=ref)
                self.assertIn('_missing', image.symbols)
                if treatment == 'warning': self.assertIn('warning', log)
        for ref in (False, True):
            self.link([obj], ['-dylib', '-u', '_missing'], reference=ref, success=False)

    def test_segment_protections(self):
        obj = self.cc('.text\n.globl _api\n_api: ret\n.section __CUSTOM,__stuff\n.quad 1\n')
        for image in self.both([obj], ['-dylib', '-segprot', '__TEXT', 'rwx', 'r', '-segprot', '__CUSTOM', 'rw', 'r']):
            self.assertEqual(image.segments['__TEXT'], (7, 1))
            self.assertEqual(image.segments['__CUSTOM'], (3, 1))

    def test_block_sequences_and_arm64e(self):
        obj = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n')
        stub = self.root / 'block.tbd'
        stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets:\n  - arm64e-macos\ninstall-name: /block\nexports:\n  - symbols:\n      - _foo\n    targets:\n      - arm64e-macos\n...\n')
        for image in self.both([obj, stub], ['-dylib']):
            self.assertIn('_foo', image.symbols)

    def test_allowable_clients(self):
        import json
        obj = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n')
        yaml = self.stub('allowable-clients:\n  - targets: [ arm64-macos ]\n    clients: [ Allowed ]\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n')
        old = self.root / 'old.tbd'
        old.write_text('--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /old\nexports:\n  - archs: [ arm64 ]\n    allowable-clients: [ Allowed ]\n    symbols: [ _foo ]\n...\n')
        v5 = self.root / 'v5.tbd'
        v5.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': {
            'target_info': [{'target': 'arm64-macos', 'min_deployment': '11.0'}],
            'install_names': [{'name': '/v5'}],
            'allowable_clients': [{'targets': ['arm64-macos'], 'clients': ['Allowed']}],
            'exported_symbols': [{'targets': ['arm64-macos'], 'data': {'global': ['_foo']}}]}}))
        provider = self.cc('.text\n.globl _foo\n_foo: ret\n')
        binary = self.root / 'clients.dylib'
        self.tool(LLD, '-arch', 'arm64', '-platform_version', 'macos', '13', '13',
                  '-dylib', '-allowable_client', 'Allowed', provider, '-o', binary)
        for library in (yaml, old, v5, binary):
            for ref in (False, True):
                with self.subTest(library=library.name, reference=ref):
                    self.link([obj, library], ['-dylib'], reference=ref, success=False)
                    self.link([obj, library], ['-dylib', '-client_name', 'Allowed'], reference=ref)
                    self.link([obj, library], ['-dylib', '-client_name', 'Denied'], reference=ref, success=False)

    def test_multitarget_clients(self):
        import json
        obj = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n')
        for target in ['arm64-macos', 'x86_64-macos']:
            for reversed_fields in [False, True]:
                fields = [f'targets: [ {target} ]', 'clients: [ Allowed ]']
                if reversed_fields:
                    fields.reverse()
                yaml = self.stub('allowable-clients:\n  - ' + fields[0] +
                                 '\n    ' + fields[1] + '\nexports:\n'
                                 '  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n')
                old = self.root / 'old.tbd'
                old.write_text('--- !tapi-tbd-v3\narchs: [ arm64, x86_64 ]\n'
                               'platform: macosx\ninstall-name: /old\nexports:\n'
                               f'  - archs: [ {target.split("-")[0]} ]\n'
                               '    allowable-clients: [ Allowed ]\n'
                               '  - archs: [ arm64 ]\n    symbols: [ _foo ]\n...\n')
                v5 = self.root / 'v5.tbd'
                v5.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': {
                    'target_info': [{'target': t, 'min_deployment': '11.0'}
                                    for t in ['arm64-macos', 'x86_64-macos']],
                    'install_names': [{'name': '/v5'}],
                    'allowable_clients': [{'targets': [target], 'clients': ['Allowed']}],
                    'exported_symbols': [{'targets': ['arm64-macos'],
                                          'data': {'global': ['_foo']}}]}}))
                for library in [yaml, old, v5]:
                    for reference in [True, False]:
                        for client in ['Allowed', 'Denied']:
                            with self.subTest(target=target, reverse=reversed_fields,
                                              format=library.name, reference=reference, client=client):
                                self.link([obj, library], ['-dylib', '-client_name', client],
                                          reference=reference, success=client == 'Allowed')

    def test_incremental_client_restrictions(self):
        obj = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n.text\n.space 65536\n')
        library = self.stub('allowable-clients:\n  - targets: [ arm64-macos ]\n    clients: [ Allowed ]\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _foo ]\n')
        argv = [BALD, '--no-fork', '--threads=1', '--incremental', '--stats', '-arch', 'arm64',
                '-platform_version', 'macos', '13', '13', '-dylib', '-client_name', 'Allowed',
                str(obj), str(library), '-o', str(self.root / 'cached')]
        env = dict(os.environ, BALD_CACHE=str(self.root / 'cache'))
        result = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        library.write_text(library.read_text().replace('Allowed', 'Denied'))
        result = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn('allowed client', result.stderr)

    def test_stub_dylib_filetype(self):
        obj = self.cc('.text\n.globl _foo\n_foo: ret\n')
        self.serial += 1
        library = self.root / 'stub.dylib'
        self.tool(LLD, '-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib', obj, '-o', library)
        data = bytearray(library.read_bytes())
        struct.pack_into('<I', data, 12, 9)
        library.write_bytes(data)
        use = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n')
        self.both([use, library], ['-dylib'])

    def test_unselected_nonobjects_in_archive(self):
        obj = self.cc('.text\n.globl _foo\n_foo: ret\n')
        text = self.root / 'lib.rmeta'
        text.write_text('metadata, not an object\n')
        foreign = self.cc('int foreign;', arch='i386', suffix='c')
        archive = self.root / 'mixed.a'
        self.tool('llvm-ar', 'rcs', archive, text, foreign, obj)
        use = self.cc('.data\n.globl _ref\n_ref: .quad _foo\n')
        for flags in (['-dylib'], ['-dylib', '-all_load'], ['-dylib', '-force_load', str(archive)]):
            self.both([use, archive], flags)
        _, log = self.link([use, archive], ['-dylib', '-all_load'])
        self.assertIn('warning', log)
        self.link([use, archive], ['-dylib', '-all_load', '-fatal_warnings'], success=False)

    def test_common_debug_map(self):
        obj = self.cc('int common; int api(void) { return common; }', flags=['-g', '-fcommon'], suffix='c')
        for image in self.both([obj], ['-dylib']):
            self.assertTrue(any(name == '_common' and kind == 0x20 for name, kind, _, _ in image.stabs), image.stabs)

    def test_common_debug_coordinates_and_winner_changes(self):
        for arch in ['arm64', 'x86_64']:
            for strong in [False, True, False]:
                a = self.cc('int common; int api(void) { return common; }', arch=arch,
                            flags=['-g', '-fcommon'], suffix='c')
                b = self.cc('int common' + (' = 7;' if strong else ';'), arch=arch,
                            flags=['-g', '-fcommon'], suffix='c')
                for flags in [['-dylib'], ['-dylib', '-dead_strip']]:
                    for image in self.both([a, b], flags, arch=arch):
                        records = [r for r in image.stabs if r[0] == '_common' and r[1] == 0x20]
                        self.assertTrue(records, image.stabs)
                        for _, _, section, value in records:
                            self.assertEqual(value, image.symbols['_common'])
                            self.assertGreater(section, 0)
                            self.assertTrue(any(addr <= value < addr + size
                                                for addr, size, _ in image.sections.values()))

    def test_partial_debug_map_preserves_same_basename_owners(self):
        for arch in ['arm64', 'x86_64']:
            inputs = []
            for directory, body in [('first', 'int common; __attribute__((weak)) int api(void){return common;}'),
                                    ('second', 'int common; __attribute__((weak)) int api(void){return 7;}')]:
                folder = self.root / directory
                folder.mkdir(exist_ok=True)
                source = folder / 'same.c'
                source.write_text(body)
                obj = folder / 'same.o'
                self.tool('clang', '-target', arch + '-apple-macos11', '-g', '-fcommon', '-c', source, '-o', obj)
                inputs.append(obj)
            for order in [inputs, inputs[::-1]]:
                partial, _ = self.link(order, ['-r'], arch=arch)
                path = self.root / f'output{self.serial}'
                moved = self.root / 'moved.o'
                path.replace(moved)
                final, _ = self.link([moved], ['-dylib'], arch=arch)
                strong = self.cc('int common = 9;', arch=arch, flags=['-g'], suffix='c')
                overridden, _ = self.link([moved, strong], ['-dylib'], arch=arch)
                records = [r for r in overridden.stabs if r[0] == '_common' and r[1] == 0x20]
                self.assertEqual(len(records), 1, overridden.stabs)
                self.assertEqual(records[0][3], overridden.symbols['_common'])

                owners = [name for name, kind, _, _ in final.stabs if kind == 0x66]
                self.assertEqual(set(owners), set(map(str, inputs)))
                self.assertEqual(len(owners), 2)
                for image in [partial, final]:
                    self.assertTrue(any(name == '_common' and kind == 0x20
                                        for name, kind, _, _ in image.stabs))
                    for name, kind, section, value in image.stabs:
                        if image is partial and (name, kind) == ('_common', 0x20):
                            self.assertEqual((section, value), (0, 0))
                            continue
                        if (name, kind) in [('_common', 0x20), ('_api', 0x24)]:
                            self.assertEqual(value, image.symbols[name], (arch, order, image is partial, name, image.stabs))
                            self.assertGreater(section, 0)

    def test_default_dylib_versions(self):
        obj = self.cc('.text\n.globl _api\n_api: ret\n')
        for flags, versions in (([], (0, 0)), (['-current_version', '2.3', '-compatibility_version', '1.2'], (0x20300, 0x10200))):
            for image in self.both([obj], ['-dylib', *flags]):
                self.assertEqual(struct.unpack_from('<II', image.commands[0xd][0], 16), versions)

    def test_dead_tlv(self):
        obj = self.cc('static _Thread_local int unused = 7; _Thread_local int hidden __attribute__((visibility("hidden"))) = 3; int api(void) { return 1; }', flags=['-O0'], suffix='c')
        for image in self.both([obj], ['-dylib', '-dead_strip']):
            self.assertNotIn('_hidden', image.symbols)
            self.assertFalse(any(name.startswith('__thread') for _, name in image.sections))

    def test_live_tlv_keeps_initializer(self):
        obj = self.cc('_Thread_local int kept = 7;', suffix='c')
        for image in self.both([obj], ['-dylib', '-dead_strip', '-undefined', 'dynamic_lookup']):
            self.assertIn('_kept', image.symbols)
            self.assertIn(('__DATA', '__thread_vars'), image.sections)
            self.assertIn(('__DATA', '__thread_data'), image.sections)
            self.assertTrue(struct.unpack_from('<I', image.data, 24)[0] & 0x800000)

    def test_weak_retention_annotation_orders(self):
        for arch in ['arm64', 'x86_64']:
            for pinned in [False, True]:
                source = ('.text\n.globl _weak\n.weak_definition _weak\n_weak: ret\n'
                          '.globl _unrelated\n_unrelated: ret\n.subsections_via_symbols\n')
                a = self.cc(source + ('.no_dead_strip _weak\n' if pinned else ''), arch)
                b = self.cc('.text\n.globl _api\n_api: ret\n.globl _weak\n.weak_definition _weak\n_weak: nop; ret\n'
                            '.subsections_via_symbols\n', arch)
                for objects in [[a, b], [b, a]]:
                    for kind in ['-dylib', '-bundle']:
                        images = self.both(objects, [kind, '-dead_strip', '-exported_symbol', '_api'], arch=arch)
                        observed = [{name for name in image.symbols if name in ['_weak', '_unrelated']}
                                    for image in images]
                        self.assertEqual(*observed, (arch, pinned, kind, objects))
                        self.assertNotIn('_unrelated', observed[0])

    def test_relocatable_weak_coalescing(self):
        source = '.text\n.globl _weak, {name}\n.weak_definition _weak\n_weak: ret\n{name}: ret\n.subsections_via_symbols\n'
        objs = [self.cc(source.format(name=name)) for name in ('_a', '_b')]
        image, _ = self.link(objs, ['-r'])
        self.assertEqual(image.sections['', '__text'][1], 12)
        unsplit = [self.cc(source.replace('.subsections_via_symbols', '').format(name=name)) for name in ('_a', '_b')]
        image, _ = self.link(unsplit, ['-r'])
        self.assertEqual(image.sections['', '__text'][1], 16)

    def test_incompatible_options(self):
        obj = self.cc('.text\n.globl _main\n_main: ret\n')
        names = self.root / 'names.txt'
        names.write_text('_main\n')
        for flags in (['-dylib', '-exported_symbols_list', str(names), '-unexported_symbol', '_other'],
                      ['-dylib', '-no_exported_symbols', '-unexported_symbols_list', str(names)],
                      ['-dylib', '-exported_symbol', '_main', '-unexported_symbol', '_other'],
                      ['-bundle', '-current_version', '1'], ['-compatibility_version', '1']):
            for ref in (False, True):
                self.link([obj], flags, reference=ref, success=False)

    def test_f26_protection_fixup_and_linkedit_growth(self):
        for arch in ('arm64', 'x86_64'):
            for count in (1, 2200):
                obj = self.cc('.text\n.globl _api\n_api: ret\n'
                              '.data\n.globl _mutable\n_mutable: .quad 7\n'
                              '.section __DATA_CONST,__const\n' + '.quad _mutable\n' * count,
                              arch)
                for chained in (False, True):
                    for segment, maximum, initial in [('', '', ''), ('__TEXT', 'rwx', 'r'),
                            ('__DATA', 'rw', 'r'), ('__DATA_CONST', 'rw', 'rw'),
                            ('__LINKEDIT', 'rw', 'r'), ('__ABSENT', 'rw', 'r')]:
                        flags = ['-dylib', '-fixup_chains' if chained else '-no_fixup_chains']
                        if segment:
                            flags += ['-segprot', segment, maximum, initial]
                        with self.subTest(arch=arch, count=count, flags=flags):
                            if segment == '__LINKEDIT':
                                for reference in (False,True):
                                    self.link([obj], flags, arch=arch, reference=reference, success=False)
                                continue
                            images = self.both([obj], flags, arch=arch)
                            self.assertEqual(images[0].segments, images[1].segments)
                            for image in images:
                                pointer, size, offset = image.sections['__DATA_CONST', '__const']
                                self.assertEqual(size, 8 * count)
                                self.assertEqual(0x80000034 in image.commands, chained)
                                self.assertIn('__DATA', image.segments)
                                # Segment flags are independent of the placement fields.
                                const = next(c for c in image.commands[0x19]
                                             if c[8:24].rstrip(b'\0') == b'__DATA_CONST')
                                self.assertEqual(struct.unpack_from('<I', const, 68)[0] & 0x10, 0x10)
                            candidate, reference = images
                            self.assertEqual([struct.unpack_from('<I', c, 68)[0] for c in candidate.commands[0x19]],
                                             [struct.unpack_from('<I', c, 68)[0] for c in reference.commands[0x19]])


    def test_f26_renamed_fixup_segment_across_linkedit_pages(self):
        for arch in ('arm64','x86_64'):
            sizes = []
            for count in (1,2200):
                obj = self.cc('.text\n.globl _api\n_api: ret\n.data\n_value: .quad 1\n'
                              '.section __MOVABLE,__data\n'+''.join(f'.quad _ext{i}\n' for i in range(count)),arch)
                stub = self.stub('exports:\n  - targets: [ '+arch+'-macos ]\n    symbols: [ '+','.join(f'_ext{i}' for i in range(count))+' ]\n')
                images = self.both([obj,stub],['-dylib','-fixup_chains',
                    '-rename_segment','__MOVABLE','__RENAMED',
                    '-segprot','__RENAMED','rw','rw'],arch=arch)
                for image in images:
                    self.assertNotIn('__MOVABLE',image.segments)
                    self.assertEqual(image.segments['__RENAMED'],(3,3))
                    self.assertEqual(image.sections['__RENAMED','__data'][1],8*count)
                    self.assertEqual(image.segments['__TEXT'],images[0].segments['__TEXT'])
                sizes.append([struct.unpack_from('<I',i.commands[0x80000034][0],12)[0] for i in images])
            # Import records and names force LINKEDIT fixup metadata growth.
            for small,large in zip(sizes[0],sizes[1]):
                self.assertGreater(large-small,4096)



if __name__ == '__main__':
    unittest.main()
