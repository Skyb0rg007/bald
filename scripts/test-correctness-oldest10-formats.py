#!/usr/bin/env python3
"""GNU/LLVM differential and retained-route coverage for F1303/F1305/F1306."""
import json
import os
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, macho


class Formats(Audit):
    reference_only = False
    native_dir = None

    def setUp(self):
        super().setUp()
        if self.native_dir:
            for flavor, binary in [('wasm-ld', 'bald-wasm'), ('ld64.lld', 'bald-macho')]:
                (self.root / flavor).unlink()
                (self.root / flavor).symlink_to(self.native_dir / binary)

    def record(self, **row):
        if path := os.environ.get('BALD_OLDEST10_FORMAT_CASES'):
            with open(path, 'a') as stream:
                stream.write(json.dumps({'test': self.id(), **row}) + '\n')

    def source(self, name, text, target, flags=()):
        path = self.root / (name + '.c')
        path.write_text(text)
        output = path.with_suffix('.o')
        self.checked(['clang', '-target', target, '-O1', '-c', *flags, path, '-o', output])
        return output

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference or self.reference_only,
                                  output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def wasm_values(self, image):
        javascript = '''const fs=require('fs'); const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const i=new WebAssembly.Instance(m,{env:{ext:x=>x+7},m:{x:x=>x+7}});
let values={}; for(const n of ['run','pa','pb','px','py']) if(i.exports[n]) values[n]=i.exports[n]();
values.imports=WebAssembly.Module.imports(m).filter(x=>x.kind==='function');
values.table=i.exports.__indirect_function_table.length; console.log(JSON.stringify(values));'''
        return json.loads(self.checked(['node', '-e', javascript, image]))

    def wasm_pair(self, objects, flags, expected):
        observations = []
        for oracle in [True, False]:
            image = self.linked('wasm-ld', objects, ['--no-entry', '--allow-undefined', '--export=run',
                                '--export-table', *flags], reference=oracle, output='oracle' if oracle else 'out')
            values = self.wasm_values(image)
            self.assertEqual(values['run'], expected)
            observations.append(values)
        self.assertEqual(observations[0], observations[1])
        self.record(kind='wasm', flags=list(map(str, flags)), values=observations)
        return observations[1]

    def test_f1303_one_undefined_function_has_one_pointer_across_objects(self):
        a = self.source('a', 'extern int ext(int); void *pa(void){return (void*)ext;}', 'wasm32')
        b = self.source('b', 'extern int ext(int); void *pa(void); void *pb(void){return (void*)ext;} '
                        'int run(void){return pa()==pb();}', 'wasm32')
        for objects in [[a, b], [b, a]]:
            for flags in [[], ['--no-gc-sections'], ['--table-base=7']]:
                with self.subTest(objects=objects, flags=flags):
                    values = self.wasm_pair(objects, [*flags, '--export=pa', '--export=pb'], 1)
                    self.assertEqual(values['pa'], values['pb'])
        archive = self.root / 'providers.a'
        self.checked(['ar', 'rcs', archive, a])
        self.wasm_pair([b, archive], ['--export=pa', '--export=pb'], 1)
        # Interning must preserve diagnostics before publishing representatives.
        for kind in ['signature', 'module', 'name']:
            left = '__attribute__((import_module("m"),import_name("x"))) int ext(int);'
            right = {'signature': '__attribute__((import_module("m"),import_name("x"))) double ext(double);',
                     'module': '__attribute__((import_module("other"),import_name("x"))) int ext(int);',
                     'name': '__attribute__((import_module("m"),import_name("other"))) int ext(int);'}[kind]
            first = self.source('conflict-a', left + 'int first(void){return ext(1);}', 'wasm32')
            last = self.source('conflict-b', right + 'int first(void); int run(void){return first()+ext(2);}', 'wasm32')
            statuses = []
            for oracle in [True, False]:
                result, _ = self.link('wasm-ld', [first, last], ['--no-entry', '--allow-undefined', '--export=run'],
                                      reference=oracle or self.reference_only)
                self.assertNotEqual(result.returncode, 0, (kind, result.stderr))
                statuses.append(result.returncode)
            self.record(kind='wasm-import-error', conflict=kind, statuses=statuses)
        # GOT maps must use the same representative as later relocations.
        first = self.source('pic-a', 'extern int ext(int); int first(void){return ext(1);}', 'wasm32', ['-fPIC'])
        last = self.source('pic-b', 'extern int ext(int); int first(void); void *pointer(void){return ext;} '
                           'int run(void){return first()+ext(2);}', 'wasm32', ['-fPIC'])
        javascript = """const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const imports=WebAssembly.Module.imports(m), host={env:{ext:x=>x+7}};
for(const r of imports){ host[r.module]??={};
if(r.kind==='global')host[r.module][r.name]=new WebAssembly.Global({value:'i32',mutable:r.module.startsWith('GOT.')||r.name==='__stack_pointer'},r.module==='GOT.func'?123:r.name==='__stack_pointer'?65536:0);
if(r.kind==='memory')host[r.module][r.name]=new WebAssembly.Memory({initial:16});
if(r.kind==='table')host[r.module][r.name]=new WebAssembly.Table({initial:128,element:'anyfunc'});}
const i=new WebAssembly.Instance(m,host);console.log(JSON.stringify({run:i.exports.run(),pointer:i.exports.pointer(),imports}));"""
        for mode in ['-pie', '-shared']:
            observations = []
            for oracle in [True, False]:
                image = self.linked('wasm-ld', [first, last], [mode, '--no-entry', '--allow-undefined',
                                    '--export=run', '--export=pointer'], reference=oracle, output='oracle' if oracle else 'out')
                values = json.loads(self.checked(['node', '-e', javascript, image]))
                self.assertEqual((values['run'], values['pointer']), (17, 123))
                observations.append(values)
            self.assertEqual(observations[0], observations[1])
            self.record(kind='wasm-pic', mode=mode, values=observations)

    def test_f1303_distinct_symbols_sharing_one_import_remain_distinct(self):
        declarations = ('__attribute__((import_module("m"),import_name("x"))) int both(int); '
                        '__attribute__((import_module("m"),import_name("x"))) int other(int); ')
        a = self.source('a', declarations + 'void *pa(void){return both;} void *px(void){return other;}', 'wasm32')
        b = self.source('b', declarations + 'void *pa(void); void *px(void); '
                        'void *pb(void){return both;} void *py(void){return other;} '
                        'int run(void){return (pa()==pb())+2*(px()==py())+4*(pa()!=px());}', 'wasm32')
        for objects in [[a, b], [b, a]]:
            self.wasm_pair(objects, ['--export=pa', '--export=pb', '--export=px', '--export=py'], 7)

    def test_f1303_retained_references_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate retained route proof')
        a = self.source('a', 'extern int ext(int); void *pa(void){return (void*)ext;}', 'wasm32')
        flags = ['--no-entry', '--allow-undefined', '--export=run', '--export-table']
        for offset in [0, 2]:
            b = self.source('b', 'extern int ext(int); void *pa(void); '
                            'int run(void){return (pa()==(void*)ext)+' + str(offset) + ';}', 'wasm32')
            image, _ = self.compare('wasm-ld', [a, b], flags)
            self.assertEqual(self.wasm_values(image)['run'], 1 + offset)
            image, stderr = self.compare('wasm-ld', [a, b], flags)
            self.assertIn('null-link', stderr)

    def macho_object(self, arch):
        return self.source('got-' + arch, 'extern int ext; int *address(void){return &ext;}', arch + '-apple-macos13')

    def macho_flags(self, arch, extra=()):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13', '-dylib',
                '-undefined', 'dynamic_lookup', '-no_uuid', *extra]

    def test_f1305_synthetic_got_renames_use_canonical_names(self):
        cases = [([], ('__DATA_CONST', '__got')),
                 (['-rename_section', '__DATA', '__got', '__FOO', '__got'], ('__FOO', '__got')),
                 (['-rename_section', '__DATA', '__got', '__DATA', '__mygot'], ('__DATA', '__mygot')),
                 (['-rename_section', '__DATA', '__got', '__DATA', '__got'], ('__DATA', '__got')),
                 (['-rename_section', '__DATA_CONST', '__got', '__FOO', '__got'], ('__DATA_CONST', '__got')),
                 (['-rename_section', '__DATA', '__got', '__FOO', '__other',
                   '-rename_segment', '__FOO', '__BAR'], ('__BAR', '__other'))]
        for arch in ['arm64', 'x86_64']:
            obj = self.macho_object(arch)
            for extra, owner in cases:
                with self.subTest(arch=arch, extra=extra):
                    observations = []
                    for oracle in [True, False]:
                        image = self.linked('ld64.lld', [obj], self.macho_flags(arch, extra), reference=oracle,
                                            output='oracle' if oracle else 'out')
                        sections = macho(image)['sections']
                        self.assertIn(owner, sections)
                        self.assertEqual(sections[owner][1], 8)
                        self.assertEqual(sections[owner][2] & 0xff, 6)
                        observations.append([list(name) for name, row in sections.items() if row[2] & 0xff == 6])
                    self.assertEqual(observations[0], observations[1])
                    self.record(kind='macho-routing', arch=arch, flags=extra, owner=owner, observations=observations)

    def test_f1305_retained_rename_edits_match_fresh_and_null(self):
        if self.reference_only:
            self.skipTest('candidate retained route proof')
        obj = self.macho_object('arm64')
        for segment, section in [('__FOO', '__got'), ('__DATA', '__renamed')]:
            flags = self.macho_flags('arm64', ['-install_name', '/oldest10-format.dylib',
                                                '-rename_section', '__DATA', '__got', segment, section])
            image, _ = self.compare('ld64.lld', [obj], flags)
            self.assertIn((segment, section), macho(image)['sections'])
            _, stderr = self.compare('ld64.lld', [obj], flags)
            self.assertIn('null-link', stderr)

    def test_f1306_slop_scale_acceptance_and_numeric_validation(self):
        valid = ['0', '2', '0x10', '010', '0b10', '4294967295']
        invalid = ['', '-1', '+2', '2.5', '2junk', '4294967296', '0x100000000', '08', ' 2']
        for arch in ['arm64', 'x86_64']:
            obj = self.macho_object(arch)
            for value in [*valid, *invalid]:
                with self.subTest(arch=arch, value=value):
                    statuses = []
                    for oracle in [True, False]:
                        result, _ = self.link('ld64.lld', [obj], self.macho_flags(arch, ['--slop_scale=' + value]),
                                              reference=oracle or self.reference_only)
                        statuses.append(result.returncode)
                        self.assertEqual(result.returncode == 0, value in valid, result.stderr.decode(errors='replace'))
                        self.assertNotIn(b'unknown flag', result.stderr)
                    self.record(kind='macho-slop', arch=arch, value=value, statuses=statuses)
            for oracle in [True, False]:
                result, _ = self.link('ld64.lld', [obj], self.macho_flags(arch, ['--slop_scale', '2']),
                                      reference=oracle or self.reference_only)
                self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Formats.binary = Path(sys.argv.pop(1)).resolve()
    if '--native-dir' in sys.argv:
        at = sys.argv.index('--native-dir')
        Formats.native_dir = Path(sys.argv[at + 1]).resolve()
        del sys.argv[at:at + 2]
    Formats.reference_only = '--reference-only' in sys.argv
    if Formats.reference_only:
        sys.argv.remove('--reference-only')
    unittest.main()
