#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""CLI regressions for Wasm resolution, partial output and generated sections.

Requires Node 22+; binary fixtures need no external compiler or LTO backend.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from script_support import load_script

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').resolve())
f = load_script('test-wasm-malformed.py', 'wasm_malformed')
u, blob, section = f.u, f.blob, f.section


def name(text):
    return blob(text.encode())


def vec(items):
    return u(len(items)) + b''.join(items)


I32_RESULT = b'\x60\x00\x01\x7f'
PAD = b'\x80\x80\x80\x80\x00'


class LinkingRegressions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-wasm-regressions-')
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def object(self, label, *, types=(), imports=(), functions=(), globals=(),
               data=(), elements=(), custom=(), features=(), memory64=False):
        """imports: (symbol, kind, module, field, type bytes).

        data: (optional symbol, segment name, flags, bytes, passive).
        Functions/globals have (symbol, type index/type bytes, body/initializer).
        """
        parts = [(1, vec(types))]
        symbols = []
        counts = {0: 0, 2: 0, 4: 0, 5: 0}
        entries = []
        for symbol, kind, module, field, ty in imports:
            entries.append(name(module) + name(field) + bytes([{0: 0, 2: 3, 4: 4, 5: 1}[kind]]) + ty)
            symbols.append(bytes([kind]) + u(0xd0) + u(counts[kind]) + name(symbol))
            counts[kind] += 1
        if data:
            entries.append(name('env') + name('__linear_memory') + bytes([2, 4 if memory64 else 0, 0]))
        if entries:
            parts.append((2, vec(entries)))
        if functions:
            parts.append((3, vec([u(ty) for _, ty, _ in functions])))
        if globals:
            parts.append((6, vec([ty + init for _, ty, init in globals])))
        for i, (symbol, _, _) in enumerate(functions):
            symbols.append(b'\0\0' + u(counts[0] + i) + name(symbol))
        for i, (symbol, _, _) in enumerate(globals):
            symbols.append(b'\x02\0' + u(counts[2] + i) + name(symbol))
        if elements:
            parts.append((9, vec(elements)))
        if data:
            parts.append((12, u(len(data))))
        if functions:
            parts.append((10, vec([blob(body) for _, _, body in functions])))
        if data:
            segments = []
            for i, (symbol, _, flags, payload, passive) in enumerate(data):
                segments.append((b'\x01' if passive else bytes([0, 0x42 if memory64 else 0x41, 0, 0x0b])) + blob(payload))
                if symbol:
                    symbols.append(b'\x01' + u(0x100 if flags & 2 else 0) + name(symbol) + u(i) + b'\0' + u(len(payload)))
            parts.append((11, vec(segments)))
        parts.extend((0, name(n) + payload) for n, payload in custom)
        metadata = name('linking') + b'\x02' + section(8, vec(symbols))
        if data:
            metadata += section(5, vec([name(n) + b'\0' + u(flags) for _, n, flags, _, _ in data]))
        parts.append((0, metadata))
        if features:
            parts.append((0, name('target_features') + vec([b'+' + name(n) for n in features])))
        path = self.dir / (label + '.o')
        self.write(path, parts)
        return path

    def write(self, path, parts):
        path.write_bytes(f.MAGIC + b''.join(section(k, p) for k, p in parts))

    def parts(self, path):
        data = path.read_bytes()
        pos = 8
        result = []
        while pos < len(data):
            kind = data[pos]
            size, pos = self.read_u(data, pos + 1)
            result.append((kind, data[pos:pos + size]))
            pos += size
        return result

    @staticmethod
    def read_u(data, pos=0):
        value, shift = 0, 0
        while True:
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, pos
            shift += 7

    def relocate(self, path, target, records):
        parts = self.parts(path)
        if isinstance(target, int):
            index = next(i for i, (k, _) in enumerate(parts) if k == target)
        else:
            index = next(i for i, (k, p) in enumerate(parts) if k == 0 and p.startswith(name(target)))
        parts.append((0, name('reloc.test') + u(index) + vec(records)))
        self.write(path, parts)

    def link(self, objects, *flags, ok=True, output='out.wasm'):
        out = self.dir / output
        if not ok:
            out.write_bytes(b'previous')
        result = subprocess.run([BINARY, '--no-entry', *flags, *map(str, objects), '-o', str(out)],
                                capture_output=True, text=True, timeout=30)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('panicked', result.stderr)
            self.assertEqual(out.read_bytes(), b'previous')
        return out if ok else result.stderr

    def execute(self, path, expression, imports='{}'):
        js = ('const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
              'const e=new WebAssembly.Instance(m,' + imports + ').exports;'
              'console.log(JSON.stringify(' + expression + '));')
        result = subprocess.run([os.environ.get('NODE', 'node'), '-e', js, str(path)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_pic_function_references_require_real_function_imports(self):
        for where in ('global', 'element'):
            with self.subTest(where=where):
                obj = self.object(where, types=[I32_RESULT], imports=[('host', 0, 'env', 'host', b'\0')],
                    globals=[('value', b'\x70\0', b'\xd2\0\x0b')] if where == 'global' else [],
                    elements=[b'\x05\x70\x01\xd2\0\x0b'] if where == 'element' else [],
                    features=['gc', 'reference-types'] if where == 'element' else [])
                out = self.link([obj], '--shared', '--allow-undefined', '--no-gc-sections')
                self.assertIn({'module': 'env', 'name': 'host', 'kind': 'function'},
                              self.execute(out, 'WebAssembly.Module.imports(m)',
                                           '{env:{host:()=>42,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:1}),'
                                           '__stack_pointer:new WebAssembly.Global({value:"i32",mutable:true},0),'
                                           '__indirect_function_table:new WebAssembly.Table({initial:8,element:"anyfunc"})}}'))

    def test_global_function_reference_signature_recovery(self):
        obj = self.object('global', types=[I32_RESULT], imports=[('host', 0, 'env', 'host', b'\0')],
                          globals=[('value', b'\x64\0\0', b'\xd2\0\x0b')], features=['gc', 'reference-types'])
        provider = self.object('provider', types=[b'\x60\x01\x7f\x01\x7f'],
                               functions=[('host', 0, b'\0\x20\0\x0b')])
        self.assertIn('function signature mismatch', self.link([obj, provider], '--export=value', '--fatal-warnings', ok=False))
        out = self.link([obj, provider], '--export=value')
        self.assertTrue(self.execute(out, '(()=>{try{e.value.value();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()'))

    def test_partial_import_identity_includes_type(self):
        obj = self.object('imports', types=[I32_RESULT, b'\x60\0\x01\x7e'], imports=[
            ('one', 0, 'env', 'host', b'\0'), ('two', 0, 'env', 'host', b'\x01')])
        partial = self.link([obj], '-r', output='partial.o')
        out = self.link([partial], '--no-gc-sections', '--allow-undefined')
        self.assertEqual(len(self.execute(out, 'WebAssembly.Module.imports(m)', '{env:{host:()=>0}}')), 2)

    def test_nonfunction_import_names_and_modules_must_agree(self):
        for kind, ty in [(2, b'\x7f\0'), (4, b'\0\0'), (5, b'\x70\0\x01')]:
            for module, field, diagnostic in [('other', 'field', 'import module mismatch'), ('env', 'other', 'import name mismatch')]:
                with self.subTest(kind=kind, diagnostic=diagnostic):
                    a = self.object('a', types=[b'\x60\0\0'], imports=[('same', kind, 'env', 'field', ty)])
                    b = self.object('b', types=[b'\x60\0\0'], imports=[('same', kind, module, field, ty)])
                    self.assertIn(diagnostic, self.link([a, b], '--allow-undefined', '--no-gc-sections', ok=False))

    def test_undefined_symbols_share_one_kind_namespace(self):
        a = self.object('function', types=[I32_RESULT], imports=[('same', 0, 'env', 'same', b'\0')])
        b = self.object('global', imports=[('same', 2, 'env', 'same', b'\x7f\0')])
        self.assertIn('symbol kind mismatch', self.link([a, b], '--allow-undefined', '--no-gc-sections', ok=False))

    def test_defined_cooperative_tls_helpers_need_abi_signatures(self):
        for helper in ('__wasm_set_tls_base', '__wasm_get_tls_base'):
            with self.subTest(helper=helper):
                obj = self.object('helper', types=[b'\x60\0\0'], functions=[(helper, 0, b'\0\x0b')],
                    data=[('tls', '.tdata', 6, b'\x2a\0\0\0', False)], features=['bulk-memory', 'mutable-globals'])
                self.assertIn('function signature mismatch: ' + helper,
                              self.link([obj], '--cooperative-threading', '--no-gc-sections', ok=False))

    def test_tls_dynamic_relocations_check_field_width(self):
        obj = self.object('tls', data=[('tls', '.tdata', 6, b'\0' * 4 + b'KEEP', False),
                                      ('x', '.data', 0, b'\x07\0\0\0', False)],
                          features=['memory64', 'atomics', 'bulk-memory', 'mutable-globals'], memory64=True)
        # DATA count, flags, i64.const 0/end, length => first field at 6.
        self.relocate(obj, 11, [b'\x05\x06\x01\0'])
        self.assertIn('dynamic data relocation width does not match memory width',
                      self.link([obj], '-mwasm64', '--shared', '--shared-memory', '-Bsymbolic', '--no-gc-sections',
                                '--export=__wasm_init_tls', '--max-memory=262144', ok=False))

    def test_custom_type_relocations_keep_their_types(self):
        obj = self.object('custom', types=[I32_RESULT], custom=[('type_refs', PAD)])
        self.relocate(obj, 'type_refs', [b'\x06\0\0'])
        out = self.link([obj], '--keep-section=type_refs')
        parts = self.parts(out)
        count = next(self.read_u(p)[0] for k, p in parts if k == 1)
        field = next(p[len(name('type_refs')):] for k, p in parts if k == 0 and p.startswith(name('type_refs')))
        self.assertLess(self.read_u(field)[0], count)

    def test_pic_map_offsets_follow_literal_passive_data(self):
        obj = self.object('map', data=[(None, '.rodata.literal', 4, b'literal', True),
                                      ('x', '.data', 0, b'MAP!', False)])
        report = self.dir / 'out.map'
        out = self.link([obj], '--shared', '--export=x', '--Map=' + str(report))
        # Symbols are nested beneath their input-contribution rows.
        row = next(line for line in report.read_text().splitlines() if line.split()[3:] == ['x'])
        offset = int(row.split()[1], 16)
        self.assertEqual(out.read_bytes()[offset:offset + 4], b'MAP!')

    def test_generated_exports_cannot_duplicate_user_export_names(self):
        # LLD 23 also emits an invalid module here. Reject the collision
        # before publishing instead of exposing a module the VM cannot load.
        obj = self.object('collision', types=[I32_RESULT], functions=[('memory', 0, b'\0\x41\x2a\x0b')])
        out = self.dir / 'out.wasm'
        out.write_bytes(b'previous')
        self.assertIn('conflicting export name: memory', self.link([obj], '--export=memory', ok=False))
        self.assertEqual(out.read_bytes(), b'previous')

    def test_memory_export_alias_cannot_replace_generated_exports(self):
        obj = self.object('alias', types=[I32_RESULT], functions=[('answer', 0, b'\0\x41\x2a\x0b')])
        for alias, flags in [
            ('__indirect_function_table', ['--export-table']),
            ('__indirect_function_table', ['--export-all', '--export-table']),
            ('__wasm_call_ctors', ['--export=__wasm_call_ctors']),
            ('__wasm_call_ctors', ['--export-all']),
            ('__wasm_call_ctors', ['--entry=__wasm_call_ctors']),
        ]:
            with self.subTest(alias=alias, flags=flags):
                self.assertIn('conflicting export name: ' + alias,
                              self.link([obj], '--export-memory=' + alias, *flags, ok=False))
        for alias in ('__indirect_function_table', '__wasm_call_ctors'):
            out = self.link([obj], '--export-memory=' + alias)
            self.assertEqual(self.execute(out, 'WebAssembly.Module.exports(m)'),
                             [{'name': alias, 'kind': 'memory'}])
        out = self.link([obj], '--export-memory=heap', '--export-table', '--export=__wasm_call_ctors')
        self.assertCountEqual(self.execute(out, 'WebAssembly.Module.exports(m)'), [
            {'name': 'heap', 'kind': 'memory'},
            {'name': '__wasm_call_ctors', 'kind': 'function'},
            {'name': '__indirect_function_table', 'kind': 'table'},
        ])


if __name__ == '__main__':
    unittest.main()
