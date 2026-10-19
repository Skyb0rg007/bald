#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Additional Wasm linking regressions; Node 22+, no compiler required."""
import unittest

from script_support import load_script

f = load_script('test-wasm-link-regressions.py', 'link_fixtures')
u, name, vec, section = f.u, f.name, f.vec, f.section


class LinkingAudit(f.LinkingRegressions):
    def symbols(self, path, symbols):
        parts = self.parts(path)
        rewritten = []
        for kind, payload in parts:
            if kind == 0 and payload.startswith(name('linking')):
                pos = len(name('linking')) + 1
                metadata = payload[:pos]
                while pos < len(payload):
                    tag = payload[pos]
                    size, start = self.read_u(payload, pos + 1)
                    metadata += section(tag, vec(symbols) if tag == 8 else payload[start:start + size])
                    pos = start + size
                payload = metadata
            rewritten.append((kind, payload))
        self.write(path, rewritten)

    def custom(self, path, label):
        return b''.join(payload[len(name(label)):] for kind, payload in self.parts(path)
                        if kind == 0 and payload.startswith(name(label)))

    def comdat(self, label, payload, group):
        obj = self.object(label, custom=[('metadata', payload)])
        parts = self.parts(obj)
        index = next(i for i, (k, p) in enumerate(parts)
                     if k == 0 and p.startswith(name('metadata')))
        group = section(7, vec([name(group) + b'\0' + vec([b'\5' + u(index)])]))
        self.write(obj, [(k, p + group if k == 0 and p.startswith(name('linking')) else p)
                         for k, p in parts])
        return obj

    def test_nonfunction_imports_inherit_explicit_names(self):
        for kind, ty, host in [(0, b'\0', '()=>{}'), (2, b'\x7f\0', '42'),
                              (4, b'\0\0', 'new WebAssembly.Tag({parameters:[]})'),
                              (5, b'\x70\0\1', 'new WebAssembly.Table({initial:1,element:"anyfunc"})')]:
            with self.subTest(kind=kind):
                a = self.object('default', types=[b'\x60\0\0'],
                                imports=[('same', kind, 'env', 'same', ty)])
                self.symbols(a, [bytes([kind]) + u(0x90) + b'\0'])
                b = self.object('explicit', types=[b'\x60\0\0'],
                                imports=[('same', kind, 'env', 'actual', ty)])
                for inputs in ([a, b], [b, a]):
                    for partial in (False, True):
                        with self.subTest(partial=partial, first=inputs[0].name):
                            objects = [self.link(inputs, '-r', output='partial.o')] if partial else inputs
                            out = self.link(objects, '--allow-undefined', '--no-gc-sections')
                            imports = self.execute(out, 'WebAssembly.Module.imports(m)', '{env:{actual:' + host + '}}')
                            self.assertEqual([i['name'] for i in imports], ['actual'])

    def test_unresolved_table_declarations_must_agree_on_type(self):
        a = self.object('table-a', imports=[('same', 5, 'env', 'host', b'\x70\0\1')])
        for ty in (b'\x6f\0\1', b'\x70\0\2', b'\x70\1\1\2'):
            b = self.object('table-b', imports=[('same', 5, 'env', 'host', ty)])
            for flags in (['--allow-undefined', '--no-gc-sections'], ['-r']):
                with self.subTest(ty=ty.hex(), flags=flags):
                    self.assertIn('type mismatch', self.link([a, b], *flags, ok=False))
        # Distinct symbols can intentionally import the same field at different types.
        b = self.object('table-other', imports=[('other', 5, 'env', 'host', b'\x6f\0\1')])
        out = self.link([a, b], '--allow-undefined', '--no-gc-sections')
        host = ('(()=>{let n=0;return {env:{get host(){return new WebAssembly.Table('
                '{initial:1,element:n++?"externref":"anyfunc"})}}}})()')
        self.assertEqual(len(self.execute(out, 'WebAssembly.Module.imports(m)', host)), 2)

    def test_partial_links_preserve_import_spelling_checks(self):
        for kind, ty in [(0, b'\0'), (2, b'\x7f\0'), (4, b'\0\0'), (5, b'\x70\0\1')]:
            a = self.object('module-a', types=[b'\x60\0\0'], imports=[('same', kind, 'env', 'field', ty)])
            for module, field, diagnostic in [('other', 'field', 'import module mismatch'),
                                               ('env', 'other', 'import name mismatch')]:
                with self.subTest(kind=kind, diagnostic=diagnostic):
                    b = self.object('module-b', types=[b'\x60\0\0'], imports=[('same', kind, module, field, ty)])
                    self.assertIn(diagnostic, self.link([a, b], '-r', ok=False))

    def test_types_used_only_by_globals_and_tables_survive_pruning(self):
        for ty in (b'\x63\1\0', b'\x70\0'):
            with self.subTest(ty=ty.hex()):
                obj = self.object('typed-null', types=[b'\x60\0\1\x7e', f.I32_RESULT],
                                  globals=[('value', ty, b'\xd0\1\x0b')], features=['reference-types'])
                out = self.link([obj], '--export=value')
                self.assertTrue(self.execute(out, 'e.value.value === null'))
        obj = self.object('typed-table', types=[b'\x60\0\1\x7e', f.I32_RESULT], features=['reference-types'])
        parts = self.parts(obj)
        parts.insert(1, (4, vec([b'\x63\1\0\1'])))
        self.write(obj, parts)
        self.symbols(obj, [b'\5\0\0' + name('table')])
        out = self.link([obj], '--export=table')
        self.assertTrue(self.execute(out, 'e.table.get(0) === null'))
        table_provider = self.link([obj], '--export=table', output='table-provider.wasm')
        for kind, ty, provider, field in [(2, b'\x63\1\0', None, 'value'),
                                           (5, b'\x63\1\0\1', table_provider, 'table')]:
            with self.subTest(import_kind=kind):
                if provider is None:
                    obj = self.object('global-provider', types=[b'\x60\0\1\x7e', f.I32_RESULT],
                        globals=[('value', b'\x63\1\0', b'\xd0\1\x0b')])
                    provider = self.link([obj], '--export=value', output='global-provider.wasm')
                obj = self.object('typed-import', types=[b'\x60\0\1\x7e', f.I32_RESULT],
                    imports=[('host', kind, 'env', 'host', ty)])
                out = self.link([obj], '--allow-undefined')
                host = 'new WebAssembly.Instance(new WebAssembly.Module(require("fs").readFileSync(' + repr(str(provider)) + '))).exports.' + field
                self.assertTrue(self.execute(out, 'true', '{env:{host:' + host + '}}'))

    def test_resolved_global_initializers_follow_dependencies(self):
        a = self.object('consumer', imports=[('seed', 2, 'env', 'seed', b'\x7f\0')],
                        globals=[('value', b'\x7f\0', b'\x23\0\x0b')])
        b = self.object('provider', globals=[('seed', b'\x7f\0', b'\x41\x2a\x0b')])
        for objects in ([a, b], [b, a]):
            for partial in (False, True):
                with self.subTest(partial=partial, first=objects[0].name):
                    inputs = [self.link(objects, '-r', output='globals.o')] if partial else objects
                    out = self.link(inputs, '--export=value')
                    self.assertEqual(self.execute(out, 'e.value.value'), 42)
        b = self.object('cycle', imports=[('value', 2, 'env', 'value', b'\x7f\0')],
                        globals=[('seed', b'\x7f\0', b'\x23\0\x0b')])
        self.assertIn('cyclic global initializer', self.link([a, b], '--export=value', ok=False))
        chain = self.object('chain', imports=[('seed', 2, 'env', 'seed', b'\x7f\0')],
            globals=[('g' + str(i), b'\x7f\0', b'\x23' + u(i) + b'\x0b') for i in range(300)])
        b = self.object('chain-seed', globals=[('seed', b'\x7f\0', b'\x41\x2a\x0b')])
        out = self.link([chain, b], '--export=g299')
        self.assertEqual(self.execute(out, 'e.g299.value'), 42)

    def test_synthetic_constructor_dispatcher_has_fixed_abi(self):
        obj = self.object('ctor-abi', types=[f.I32_RESULT],
                          imports=[('__wasm_call_ctors', 0, 'env', '__wasm_call_ctors', b'\0')],
                          functions=[('result', 0, b'\0\x10' + f.PAD + b'\x0b')])
        self.relocate(obj, 10, [b'\0\4\0'])
        self.assertIn('__wasm_call_ctors signature', self.link([obj], '--export=result', ok=False))

    def test_partial_links_preserve_custom_section_comdats(self):
        a = self.comdat('metadata-a', b'A', 'first')
        b = self.comdat('metadata-b', b'B', 'second')
        losing = self.comdat('metadata-losing', b'X', 'first')
        ordinary = self.object('ordinary', custom=[('metadata', b'C')])
        direct = self.link([a, b, ordinary, losing])
        self.assertEqual(self.custom(direct, 'metadata'), b'ABC')
        partial = self.link([a, b, ordinary], '-r', output='metadata.o')
        partial = self.link([partial], '-r', output='metadata-again.o')
        out = self.link([partial, losing])
        self.assertEqual(self.custom(out, 'metadata'), b'ABC')

    def test_partial_section_offsets_accept_negative_addends(self):
        obj = self.object('negative-offset', custom=[('.debug_info', b'\0' * 4), ('.debug_line', b'abcd')])
        index = next(i for i, (k, p) in enumerate(self.parts(obj)) if k == 0 and p.startswith(name('.debug_line')))
        self.symbols(obj, [b'\3\2' + u(index)])
        self.relocate(obj, '.debug_info', [b'\11\0\0\x7f'])
        direct = self.link([obj])
        partial = self.link([obj], '-r', output='negative.o')
        partial = self.link([partial], '-r', output='negative-again.o')
        out = self.link([partial])
        self.assertEqual(self.custom(direct, '.debug_info'), b'\xff' * 4)
        self.assertEqual(self.custom(out, '.debug_info'), b'\xff' * 4)

    def test_weak_function_index_uses_keep_trap_stubs(self):
        for where in ('global', 'element'):
            with self.subTest(where=where):
                obj = self.object('weak-index', types=[f.I32_RESULT],
                    imports=[('missing', 0, 'env', 'missing', b'\0')],
                    globals=[('value', b'\x70\0', b'\xd2\0\x0b')] if where == 'global' else [],
                    elements=[b'\x05\x70\x01\xd2\0\x0b'] if where == 'element' else [],
                    features=['gc', 'reference-types'])
                parts = [(k, p.replace(u(0xd0), u(0xd1)) if k == 0 and p.startswith(name('linking')) else p)
                         for k, p in self.parts(obj)]
                self.write(obj, parts)
                flags = ['--export=value'] if where == 'global' else []
                out = self.link([obj], *flags)
                expression = ('(()=>{try{e.value.value();return false}'
                              'catch(x){return x instanceof WebAssembly.RuntimeError}})()') if where == 'global' else 'true'
                self.assertTrue(self.execute(out, expression))

    def test_pic_reexports_keep_real_function_imports(self):
        obj = self.object('reexport', types=[f.I32_RESULT], imports=[('host', 0, 'env', 'host', b'\0')])
        parts = self.parts(obj)
        parts.insert(2, (7, vec([name('result') + b'\0\0'])))
        self.write(obj, parts)
        for flag in ('--shared', '--pie'):
            with self.subTest(flag=flag):
                out = self.link([obj], flag, '--allow-undefined')
                self.assertEqual(self.execute(out, 'e.result()',
                    '{env:{host:()=>42,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:1})}}'), 42)


def load_tests(loader, tests, pattern):
    # Reuse fixture methods; the earlier batch has its own acceptance run.
    return unittest.TestSuite(LinkingAudit(n) for n in LinkingAudit.__dict__ if n.startswith('test_'))


if __name__ == '__main__':
    unittest.main()
