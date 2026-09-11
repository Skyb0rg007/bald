#!/usr/bin/env python3
"""GC/typed-reference tests; Node 26.8+ (NODE) and Wasmtime 48+ (WASMTIME).

These binary fixtures use standard linking metadata and padded type relocations.
LLVM's object reader does not yet accept GC types, so assertions use executable
results and the linker's independent wasmparser validation, not LLD parity.
"""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').resolve())
NODE = os.environ.get('NODE', 'node')
WASMTIME = os.environ.get('WASMTIME', 'wasmtime')
FLAGS = shlex.split(os.environ.get('BALD_WASM_ARGS', ''))
MEMORY64 = os.environ.get('BALD_WASM_TEST_MEMORY64') == '1'
NODE_FLAGS = []
if MEMORY64:
    options = subprocess.run([NODE, '--v8-options'], capture_output=True, text=True, check=True).stdout
    if '--experimental-wasm-memory64' in options:
        NODE_FLAGS.append('--experimental-wasm-memory64')


def leb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def signed(n):
    out = bytearray()
    while True:
        byte = n & 127
        n >>= 7
        if (n == 0 and byte < 64) or (n == -1 and byte >= 64):
            return bytes(out + bytes([byte]))
        out.append(byte | 128)


def blob(b):
    return leb(len(b)) + b


def name(s):
    return blob(s.encode())


def section(kind, b):
    return bytes([kind]) + blob(b)


def vec(items):
    return leb(len(items)) + b''.join(items)


def ref(index, nullable=True):
    return bytes([0x63 if nullable else 0x64]) + signed(index)

def exact(index, nullable=True):
    return bytes([0x63 if nullable else 0x64, 0x62]) + leb(index)


def func(params=(), results=()):
    return b'\x60' + vec(params) + vec(results)


I32 = b'\x7f'
STRUCT = b'\x5f\x01\x7f\x00'
ARRAY = b'\x5e\x7f\x01'


class Body:
    def __init__(self, locals_bytes=b'\x00'):
        self.data = bytearray(locals_bytes)
        self.relocs = []

    def op(self, b):
        self.data.extend(b)
        return self

    def index(self, kind, index, value=None):
        self.relocs.append((kind, len(self.data), index))
        value = index if value is None else value
        self.data.extend([(value >> (7 * i)) & 127 | (128 if i < 4 else 0) for i in range(5)])
        return self

    def end(self):
        return self.op(b'\x0b')

    def data_index(self, index):
        return self.op(bytes([(index >> (7 * i)) & 127 | (128 if i < 4 else 0) for i in range(5)]))


class GcTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-gc-')
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def object(self, label, types, functions=(), imports=(), globals=(), global_imports=(), tables=(), constructors=(), data=(), active_data=(), elements=(), tags=(), tag_imports=(), emit_features=True, table_imports=()):
        parts = [section(1, vec(types))]
        imp = [name('env') + name(n) + b'\x00' + leb(t) for n, t in imports]
        imp += [name('env') + name(n) + b'\x03' + t for n, t in global_imports]
        imp += [name('env') + name(n) + b'\x04\x00' + leb(t) for n, t in tag_imports]
        imp += [name('env') + name(n) + b'\x01' + t for n, t in table_imports]
        if data or active_data:
            imp.append(name('env') + name('__linear_memory') + bytes([2, 4 if MEMORY64 else 0, 0]))
        if imp:
            parts.append(section(2, vec(imp)))
        if functions:
            parts.append(section(3, vec([leb(t) for _, t, _ in functions])))
        if tables:
            parts.append(section(4, vec([t for _, t in tables])))
        if tags:
            parts.append(section(13, vec([b'\x00' + leb(t) for _, t in tags])))
        if globals:
            parts.append(section(6, vec([t + init for _, t, init in globals])))
        symbols = []
        names = {}

        def symbol(n, kind, index, undefined=False):
            names[n] = len(symbols)
            symbols.append(bytes([kind]) + leb(0x10 if undefined else 0) + leb(index) + (b'' if undefined else name(n)))

        for i, (n, _) in enumerate(imports):
            symbol(n, 0, i, True)
        for i, (n, _, _) in enumerate(functions):
            symbol(n, 0, len(imports) + i)
        for i, (n, _) in enumerate(global_imports):
            symbol(n, 2, i, True)
        for i, (n, _, _) in enumerate(globals):
            symbol(n, 2, len(global_imports) + i)
        for i, (n, _) in enumerate(table_imports):
            symbol(n, 5, i, True)
        for i, (n, _) in enumerate(tables):
            symbol(n, 5, len(table_imports) + i)
        for i, (n, _) in enumerate(tag_imports):
            symbol(n, 4, i, True)
        for i, (n, _) in enumerate(tags):
            symbol(n, 4, len(tag_imports) + i)
        code = bytearray(leb(len(functions)))
        relocations = []
        if elements:
            parts.append(section(9, vec(elements)))
        if data or active_data:
            parts.append(section(12, leb(len(data) + len(active_data))))
        code_section = len(parts)
        for _, _, body in functions:
            code.extend(leb(len(body.data)))
            offset = len(code)
            for kind, pos, index in body.relocs:
                if isinstance(index, str):
                    index = names[index]
                relocations.append(bytes([kind]) + leb(offset + pos) + leb(index))
            code.extend(body.data)
        if functions:
            parts.append(section(10, code))
        if data or active_data:
            segments = [b'\x01' + blob(d) for d in data]
            segments += [bytes([0, 0x42 if MEMORY64 else 0x41, 0, 0x0b]) + blob(d) for d in active_data]
            parts.append(section(11, vec(segments)))
        metadata = name('linking') + b'\x02' + section(8, vec(symbols))
        if data or active_data:
            metadata += section(5, vec([name('.rodata.literal') + b'\x00\x04'] * (len(data) + len(active_data))))
        if constructors:
            metadata += section(6, vec([leb(100) + leb(names[n]) for n in constructors]))
        parts.append(section(0, metadata))
        if relocations:
            parts.append(section(0, name('reloc.CODE') + leb(code_section) + vec(relocations)))
        features = ['gc', 'reference-types', 'typed-function-references', 'atomics', 'bulk-memory'] + (['memory64'] if MEMORY64 else [])
        if emit_features:
            parts.append(section(0, name('target_features') + vec([b'+' + name(f) for f in features])))
        path = self.dir / (label + '.o')
        path.write_bytes(b'\0asm\x01\0\0\0' + b''.join(parts))
        return path

    def link(self, objects, *flags, output='out.wasm', ok=True):
        path = self.dir / output
        p = subprocess.run([BINARY, *FLAGS, '--no-entry', *flags, *map(str, objects), '-o', str(path)], capture_output=True, text=True)
        if ok:
            self.assertEqual(p.returncode, 0, p.stderr)
            return path
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn('panicked', p.stderr)
        return p.stderr

    def execute(self, path, expression='e.result()', expected='42', imports='{}', node_flags=()):
        js = "const e=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))," + imports + ").exports; console.log(" + expression + ");"
        p = subprocess.run([NODE, *NODE_FLAGS, *node_flags, '-e', js, str(path)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), expected)

    def execute_continuation(self, path):
        p = subprocess.run([WASMTIME, '-W', 'stack-switching=y', '--invoke', 'result', str(path)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), '42')

    def roundtrips(self, objects, *flags):
        for partial in (False, True):
            inputs = objects
            if partial:
                inputs = [self.link(objects, '-r', output='combined.o')]
            for compressed in (False, True):
                extra = ['--compress-relocations', '--strip-all'] if compressed else []
                yield self.link(inputs, '--export=result', *flags, *extra)

    def test_struct_array_and_type_index_shift(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x2a\xfb\x00').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('struct', [STRUCT, func(results=[I32])], [('result', 1, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)
        body = Body().op(b'\x41\x2a\x41\x03\xfb\x06').index(6, 0).op(b'\x41\x01\xfb\x0b').index(6, 0).end()
        obj = self.object('array', [ARRAY, func(results=[I32])], [('result', 1, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_shared_gc_atomic_type_indices(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        for composite, tail in [(b'\x65\x5f\x01\x7f\x01', b'\x00'), (b'\x65' + ARRAY, b'')]:
            array = not tail
            body = Body().op(b'\x41\x2a' + (b'\x41\x03' if array else b'') + b'\xfb' + (b'\x06' if array else b'\x00')).index(6, 0)
            body.op((b'\x41\x01' if array else b'') + b'\xfe' + (b'\x67' if array else b'\x5c') + b'\x00').index(6, 0).op(tail).end()
            obj = self.object('shared', [composite, func(results=[I32])], [('result', 1, body)])
            for out in self.roundtrips([pad, obj]):
                self.execute(out, node_flags=['--experimental-wasm-shared'])

    def test_shared_table_atomic_relocations(self):
        shared = b'\x65\x5f\x01\x7f\x01'
        # Shift both the table namespace and the type namespace.
        pad = self.object('padding', [func([I32] * n) for n in range(70)], tables=[('pad', b'\x70\x00\x01')])
        for wide in (False, True):
            addr = b'\x42\x00' if wide else b'\x41\x00'
            table = ref(0) + bytes([7 if wide else 3, 1, 2])
            body = Body().op(addr + b'\x41\x2a\xfb\x00').index(6, 0).op(b'\xfe\x59\x00').index(20, 'custom', 0)
            body.op(addr + b'\xfe\x58\x00').index(20, 'custom', 0).op(b'\xfe\x5c\x00').index(6, 0).op(b'\x00').end()
            obj = self.object('shared_table', [shared, func(results=[I32])], [('result', 1, body)], tables=[('custom', table)])
            for out in self.roundtrips([pad, obj], '--export=pad'):
                # Node 26 rejects shared tables; output validation checks the body.
                self.assertTrue(out.is_file())

    def test_shared_table_cross_object_identity(self):
        shared = b'\x65\x5f\x01\x7f\x01'
        provider = self.object('provider', [shared], tables=[('custom', ref(0) + b'\x03\x01\x02')])
        body = Body().op(b'\x41\x00\xfe\x58\x00').index(20, 'custom', 0).op(b'\xd1\x41\x29\x6a').end()
        consumer = self.object('consumer', [STRUCT, shared, func(results=[I32])], [('result', 2, body)], table_imports=[('custom', ref(1) + b'\x03\x01\x02')])
        for inputs in ([provider, consumer], [consumer, provider]):
            for out in self.roundtrips(inputs):
                self.assertTrue(out.is_file())
        for out in self.roundtrips([consumer], '--allow-undefined'):
            self.assertTrue(out.is_file())
        mismatch = self.object('mismatch', [shared], tables=[('custom', ref(0) + b'\x01\x01\x02')])
        self.link([mismatch, consumer], '--export=result', ok=False)

    def test_shared_table_validation(self):
        obj = self.object('invalid_element', [], tables=[('bad', b'\x70\x03\x01\x02')])
        self.link([obj], '--export=bad', ok=False)
        obj = self.object('reserved', [], table_imports=[('__indirect_function_table', b'\x65\x70\x03\x01\x02')])
        self.assertIn('shared LLVM indirect function tables', self.link([obj], ok=False))
        body = Body().op(b'\x41\x00\xfe\x58\x00\x00\xd1').end()
        obj = self.object('unrelocated', [func(results=[I32])], [('result', 0, body)], tables=[('custom', b'\x65\x6e\x03\x01\x02')], emit_features=False)
        self.assertIn('requires a padded', self.link([obj], '--export=result', ok=False))

    def test_shared_global_atomics_across_objects(self):
        provider = self.object('provider', [], globals=[('value', I32 + b'\x03', b'\x41\x29\x0b')])
        pad = self.object('padding', [], globals=[('pad', I32 + b'\x03', b'\x41\x00\x0b')])
        body = Body().op(b'\x41\x01\xfe\x51\x00').index(7, 'value', 0).op(b'\x1a\xfe\x4f\x00').index(7, 'value', 0).end()
        obj = self.object('consumer', [func(results=[I32])], [('result', 0, body)], global_imports=[('value', I32 + b'\x03')])
        for inputs in ([pad, provider, obj], [obj, provider, pad]):
            for out in self.roundtrips(inputs, '--export=pad'):
                # Node 26 rejects shared globals; the linker validates every output.
                self.assertTrue(out.is_file())

    def test_shared_gc_cross_object_identity(self):
        shared = b'\x65\x5f\x01\x7f\x01'
        read = Body().op(b'\x20\x00\xfe\x5c\x00').index(6, 0).op(b'\x00').end()
        provider = self.object('provider', [shared, func([ref(0)], [I32])], [('read', 1, read)])
        body = Body().op(b'\x41\x2a\xfb\x00').index(6, 1).op(b'\x10').index(0, 'read', 0).end()
        consumer = self.object('consumer', [shared[1:], shared, func([ref(1)], [I32]), func(results=[I32])], [('result', 3, body)], imports=[('read', 2)])
        for inputs in ([provider, consumer], [consumer, provider]):
            for out in self.roundtrips(inputs):
                self.execute(out, node_flags=['--experimental-wasm-shared'])
        mismatch = self.object('mismatch', [shared[1:], func([ref(0)], [I32])], [('read', 1, Body().op(b'\x41\x2a').end())])
        self.link([mismatch, consumer], '--export=result', '--fatal-warnings', ok=False)

    def test_shared_abstract_globals_and_locals(self):
        ty = b'\x63\x65\x6e'
        body = Body(b'\x01\x01' + ty).op(b'\x23').index(7, 'empty', 0).op(b'\x21\x00\x20\x00\xd1\x41\x29\x6a').end()
        obj = self.object('shared', [func(results=[I32])], [('result', 0, body)], globals=[('empty', ty + b'\x00', b'\xd0\x65\x6e\x0b')], emit_features=False)
        for out in self.roundtrips([obj]):
            self.execute(out, node_flags=['--experimental-wasm-shared'])

    def test_shared_i31_constant(self):
        body = Body().op(b'\x23').index(7, 'value', 0).op(b'\xfb\x1d').end()
        obj = self.object('shared', [func(results=[I32])], [('result', 0, body)], globals=[('value', b'\x64\x65\x6c\x00', b'\x41\x2a\xfe\x72\x0b')])
        for out in self.roundtrips([obj]):
            # Node 26 does not implement ref.i31_shared yet.
            self.assertTrue(out.is_file())
        body = Body().op(b'\x41\x2a\xfe\x72\xfb\x1d').end()
        obj = self.object('shared_code', [func(results=[I32])], [('result', 0, body)])
        for out in self.roundtrips([obj]):
            self.assertTrue(out.is_file())

    def test_shared_i31_element_constant(self):
        ty = b'\x63\x65\x6c'
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).op(b'\xfb\x1d').end()
        obj = self.object('shared_element', [b'\x5e' + ty + b'\x01', func(results=[I32])], [('result', 1, body)], elements=[b'\x05' + ty + b'\x01\x41\x2a\xfe\x72\x0b'])
        for out in self.roundtrips([obj]):
            self.assertTrue(out.is_file())

    def test_shared_mismatches_and_missing_atomic_relocations(self):
        provider = self.object('provider', [], globals=[('value', I32 + b'\x03', b'\x41\x2a\x0b')])
        body = Body().op(b'\x23').index(7, 'value', 0).end()
        consumer = self.object('consumer', [func(results=[I32])], [('result', 0, body)], global_imports=[('value', I32 + b'\x01')])
        self.link([provider, consumer], '--export=result', ok=False)
        body = Body().op(b'\xfe\x4f\x00\x00').end()
        obj = self.object('bad_atomic', [func(results=[I32])], [('result', 0, body)], globals=[('value', I32 + b'\x03', b'\x41\x2a\x0b')], emit_features=False)
        self.assertIn('requires a padded', self.link([obj], '--export=result', ok=False))
        obj = self.object('shared_function', [b'\x65' + func()])
        self.assertIn('shared function types are unsupported', self.link([obj], ok=False))
        obj = self.object('invalid_shared_field', [STRUCT, b'\x65\x5f\x01' + ref(0) + b'\x00'])
        self.link([obj], ok=False)
        body = Body().op(b'\xd0').index(6, 0).op(b'\xfe\x5c\x00\x00\x00').end()
        obj = self.object('missing_atomic_type', [b'\x65\x5f\x01\x7f\x01', func(results=[I32])], [('result', 1, body)])
        self.assertIn('requires a padded', self.link([obj], '--export=result', ok=False))

    def test_continuation_create_and_resume(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\xd2').index(0, 'hidden', 0).op(b'\xe0').index(6, 1).op(b'\xe3').index(6, 1).op(b'\x00').end()
        obj = self.object('continuation', [func(results=[I32]), b'\x5d\x00'], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute_continuation(out)

    def test_descriptor_construction(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        group = b'\x4e\x02\x4d\x01' + STRUCT + b'\x4c\x00' + STRUCT
        body = Body().op(b'\x41\x2a\x41\x07\xfb\x00').index(6, 1).op(b'\xfb\x20').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('descriptor', [group, func(results=[I32])], [('result', 2, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])

    def test_exact_reference_globals_and_locals(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body(b'\x01\x01\x63\x62').index(6, 0).op(b'\x23').index(7, 'empty', 0).op(b'\x21\x00\x20\x00\xd1\x41\x29\x6a').end()
        obj = self.object('exact', [STRUCT, func(results=[I32])], [('result', 1, body)], globals=[('empty', exact(0) + b'\x00', b'\xd0\x62\x00\x0b')])
        for out in self.roundtrips([pad, obj]):
            self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])

    def test_descriptor_get_and_identity_cast(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        group = b'\x4e\x02\x4d\x01' + STRUCT + b'\x4c\x00' + STRUCT
        body = Body(b'\x01\x01\x63\x62').index(6, 1).op(b'\x41\x07\x41\x2a\xfb\x00').index(6, 1).op(b'\x22\x00\xfb\x20').index(6, 0).op(b'\x20\x00\xfb\x23').index(6, 0).op(b'\xfb\x22').index(6, 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        obj = self.object('descriptor-cast', [group, func(results=[I32])], [('result', 2, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])

    def test_descriptor_constant_globals_and_elements(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        group = b'\x4e\x02\x4d\x01' + STRUCT + b'\x4c\x00' + STRUCT
        read = Body().op(b'\x23').index(7, 'object', 1).op(b'\xfb\x22').index(6, 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        obj = self.object('descriptor-globals', [group, func(results=[I32])], [('result', 2, read)], globals=[('descriptor', exact(1, False) + b'\x00', b'\x41\x2a\xfb\x00\x01\x0b'), ('object', exact(0, False) + b'\x00', b'\x41\x07\x23\x00\xfb\x20\x00\x0b')])
        for out in self.roundtrips([pad, obj]):
            self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 2).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 2).op(b'\xfb\x22').index(6, 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        expr = b'\x41\x07\x41\x2a\xfb\x00\x01\xfb\x20\x00\x0b'
        obj = self.object('descriptor-elements', [group, b'\x5e' + exact(0) + b'\x01', func(results=[I32])], [('result', 3, body)], elements=[b'\x05' + exact(0, False) + b'\x01' + expr])
        for out in self.roundtrips([pad, obj]):
            self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])

    def test_descriptor_cross_object_identity(self):
        group = b'\x4e\x02\x4d\x01' + STRUCT + b'\x4c\x00' + STRUCT
        make = Body().op(b'\x41\x2a\x41\x07\xfb\x00').index(6, 1).op(b'\xfb\x20').index(6, 0).end()
        a = self.object('desc-provider', [group, func(results=[exact(0, False)])], [('make', 2, make)])
        shifted = b'\x4e\x02\x4d\x02' + STRUCT + b'\x4c\x01' + STRUCT
        read = Body().op(b'\x10').index(0, 'make', 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        b = self.object('desc-consumer', [func(), shifted, func(results=[exact(1, False)]), func(results=[I32])], [('result', 4, read)], imports=[('make', 3)])
        for inputs in ([a, b], [b, a]):
            for out in self.roundtrips(inputs):
                self.execute(out, node_flags=['--experimental-wasm-custom-descriptors'])
        shared = self.link([a], '--shared', output='descriptors.so')
        self.link([b, shared], '--shared', '--export=result')

    def test_invalid_descriptors_and_exact_globals(self):
        bad = self.object('bad-descriptor', [b'\x4e\x02\x4d\x01' + STRUCT + STRUCT])
        self.link([bad], ok=False)
        a = self.object('ordinary-global', [STRUCT], globals=[('value', ref(0) + b'\x00', b'\xd0\x00\x0b')])
        b = self.object('exact-global', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x23').index(7, 'value', 0).op(b'\xd1\x41\x29\x6a').end())], global_imports=[('value', exact(0) + b'\x00')])
        self.link([a, b], '--export=result', ok=False)

    def test_continuation_bind(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x2a\xd2').index(0, 'hidden', 0).op(b'\xe0').index(6, 1).op(b'\xe1').index(6, 1).index(6, 3).op(b'\xe3').index(6, 3).op(b'\x00').end()
        obj = self.object('bind', [func([I32], [I32]), b'\x5d\x00', func(results=[I32]), b'\x5d\x02'], [('hidden', 0, Body().op(b'\x20\x00').end()), ('result', 2, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute_continuation(out)

    def test_continuation_suspend_handler_and_resume(self):
        pad = self.object('padding', [func()], tags=[('padding', 0)])
        hidden = Body().op(b'\xe2').index(10, 'pause', 0).end()
        body = Body().op(b'\x02').index(6, 3).op(b'\xd2').index(0, 'hidden', 0).op(b'\xe0').index(6, 1).op(b'\xe3').index(6, 1).op(b'\x01\x00').index(10, 'pause', 0).op(b'\x00\x41\x01\x0f\x0b\xe3').index(6, 1).op(b'\x00\x41\x2a').end()
        obj = self.object('suspend', [func(), b'\x5d\x00', func(results=[I32]), func(results=[ref(1, False)])], [('hidden', 0, hidden), ('result', 2, body)], tags=[('pause', 0)])
        for out in self.roundtrips([pad, obj], '--export=padding'):
            self.execute_continuation(out)

    def test_continuation_cross_object_identity(self):
        make = Body().op(b'\xd2').index(0, 'hidden', 0).op(b'\xe0').index(6, 1).end()
        a = self.object('make-cont', [func(results=[I32]), b'\x5d\x00', func(results=[ref(1, False)])], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('make', 2, make)])
        body = Body().op(b'\x10').index(0, 'make', 0).op(b'\xe3').index(6, 2).op(b'\x00').end()
        b = self.object('use-cont', [func(), func(results=[I32]), b'\x5d\x01', func(results=[ref(2, False)])], [('result', 1, body)], imports=[('make', 3)])
        for inputs in ([a, b], [b, a]):
            for out in self.roundtrips(inputs):
                self.execute_continuation(out)
        provider = self.link([a], '--shared', output='continuations.so')
        self.link([b, provider], '--shared', '--export=result')
        partial = self.link([b], '-r', output='continuation-consumer.o')
        self.link([partial, provider], '--shared', '--export=result')

    def test_continuation_tag_relocation_required(self):
        body = Body().op(b'\xe2\x00\x41\x2a').end()
        obj = self.object('missing-tag-relocation', [func(), b'\x5d\x00', func(results=[I32])], [('result', 2, body)], tags=[('pause', 0)])
        self.assertIn('stack-switching tag index requires', self.link([obj], '--export=result', ok=False))
        bad = self.object('invalid-continuation-type', [STRUCT, b'\x5d\x00'])
        self.link([bad], ok=False)

    def test_continuation_control_tag_results(self):
        hidden = Body().op(b'\xe2').index(10, 'pause', 0).end()
        body = Body(b'\x01\x01\x63').index(6, 3).op(b'\x02').index(6, 4).op(b'\xd2').index(0, 'hidden', 0).op(b'\xe0').index(6, 1).op(b'\xe3').index(6, 1).op(b'\x01\x00').index(10, 'pause', 0).op(b'\x00\x0f\x0b\x21\x00\x41\x2a\x20\x00\xe3').index(6, 3).op(b'\x00').end()
        obj = self.object('control-result', [func(results=[I32]), b'\x5d\x00', func([I32], [I32]), b'\x5d\x02', func(results=[ref(3, False)])], [('hidden', 0, hidden), ('result', 0, body)], tags=[('pause', 0)])
        for out in self.roundtrips([obj]):
            self.execute_continuation(out)

    def test_continuation_null_globals(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x23').index(7, 'empty', 0).op(b'\xd1\x41\x29\x6a').end()
        obj = self.object('cont-global', [func(results=[I32]), b'\x5d\x00'], [('result', 0, body)], globals=[('empty', ref(1) + b'\x00', b'\xd0\x01\x0b')])
        for out in self.roundtrips([pad, obj]):
            self.execute_continuation(out)

    def test_cross_object_recursive_type_identity(self):
        group_a = b'\x4e\x02' + b'\x5f\x01' + ref(1) + b'\x00' + b'\x5f\x01' + ref(0) + b'\x00'
        group_b = b'\x4e\x02' + b'\x5f\x01' + ref(2) + b'\x00' + b'\x5f\x01' + ref(1) + b'\x00'
        make = Body().op(b'\xd0').index(6, 1).op(b'\xfb\x00').index(6, 0).end()
        a = self.object('provider', [group_a, func(results=[ref(0, False)])], [('make', 2, make)])
        read = Body().op(b'\x10').index(0, 'make', 0).op(b'\xfb\x02').index(6, 1).op(b'\x00\xd1\x41\x29\x6a').end()
        b = self.object('consumer', [func([I32]), group_b, func(results=[ref(1, False)]), func(results=[I32])], [('result', 4, read)], imports=[('make', 3)])
        for objects in ([a, b], [b, a]):
            for out in self.roundtrips(objects):
                self.execute(out)

    def test_typed_local_call_ref_and_declaration(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        callee = Body().op(b'\x41\x2a').end()
        body = Body(b'\x01\x01\x63').index(6, 0).op(b'\xd2').index(0, 'callee', 0).op(b'\x21\x00\x20\x00\x14').index(6, 0).end()
        obj = self.object('typed-call', [func(results=[I32])], [('callee', 0, callee), ('result', 0, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_typed_globals_and_constant_struct(self):
        pad = self.object('padding', [func([I32])])
        body = Body().op(b'\x23').index(7, 'value', 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('global', [STRUCT, func(results=[I32])], [('result', 1, body)], globals=[('value', ref(0, False) + b'\x00', b'\x41\x2a\xfb\x00\x00\x0b')])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_subtyping_cast_and_typed_table(self):
        parent = b'\x50\x00' + STRUCT
        child = b'\x4f\x01\x00' + STRUCT
        body = Body().op(b'\x41\x2a\xfb\x00').index(6, 1).op(b'\xfb\x16').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('subtype', [parent, child, func(results=[I32])], [('result', 2, body)], tables=[('refs', ref(0) + b'\x00\x01')])
        for out in self.roundtrips([obj], '--export=refs'):
            self.execute(out)
            self.execute(out, 'e.refs.length', '1')

    def test_incompatible_struct_signature_does_not_compare_raw_indices(self):
        a = self.object('a', [STRUCT, func(results=[ref(0, False)])], [('make', 1, Body().op(b'\x41\x2a\xfb\x00').index(6, 0).end())])
        b = self.object('b', [ARRAY, func(results=[ref(0, False)]), func(results=[I32])], [('result', 2, Body().op(b'\x10').index(0, 'make', 0).op(b'\x1a\x41\x2a').end())], imports=[('make', 1)])
        for partial in (False, True):
            error = self.link([a, b], '--fatal-warnings', *(['-r'] if partial else ['--export=result']), ok=False)
            self.assertIn('signature mismatch', error)

    def test_missing_type_relocation_rejected_and_output_preserved(self):
        obj = self.object('bad', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\xfb\x01\x00\x1a\x41\x2a').end())])
        out = self.dir / 'out.wasm'
        for flags in ([], ['-r']):
            out.write_bytes(b'previous output')
            self.assertIn('requires a padded R_WASM_TYPE_INDEX_LEB', self.link([obj], *flags, ok=False))
            self.assertEqual(out.read_bytes(), b'previous output')

    def test_invalid_recursive_reference_and_nonfunction_type(self):
        for types, index, message in [
            ([b'\x5f\x01' + ref(1) + b'\x00'], 0, 'outside its recursion group'),
            ([STRUCT], 0, 'non-function type'),
        ]:
            obj = self.object('bad', types, [('result', index, Body().op(b'\x41\x2a').end())])
            self.assertIn(message, self.link([obj], '--export=result', ok=False))

    def test_typed_imported_globals_across_objects(self):
        a = self.object('provider', [STRUCT], globals=[('value', ref(0, False) + b'\x00', b'\x41\x2a\xfb\x00\x00\x0b')])
        body = Body().op(b'\x23').index(7, 'value', 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        b = self.object('consumer', [func([I32]), STRUCT, func(results=[I32])], [('result', 2, body)], global_imports=[('value', ref(1, False) + b'\x00')])
        for objects in ([a, b], [b, a]):
            for out in self.roundtrips(objects):
                self.execute(out)
        provider = self.link([a], '--export=value', output='provider.wasm')
        consumer = self.link([b], '--export=result', '--allow-undefined')
        self.execute(consumer, imports="{env:{value:new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(" + repr(str(provider)) + "))).exports.value}}")

    def test_constructor_wrappers_keep_typed_parameters_and_results(self):
        make = Body().op(b'\x41\x2a\xfb\x00').index(6, 0).end()
        read = Body().op(b'\x20\x00\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('constructors', [STRUCT, func(results=[ref(0, False)]), func([ref(0)], [I32]), b'\x50\x00' + func()],
                          [('make', 1, make), ('read', 2, read), ('init', 3, Body().end())], constructors=['init'])
        for partial in (False, True):
            inputs = [self.link([obj], '-r', output='ctors.o')] if partial else [obj]
            out = self.link(inputs, '--export=make', '--export=read')
            self.execute(out, 'e.read(e.make())')

    def test_missing_wrap_import_copies_recursive_type_dependencies(self):
        make = Body().op(b'\x41\x2a\xfb\x00').index(6, 0).end()
        a = self.object('make', [STRUCT, func(results=[ref(0, False)])], [('make', 1, make)])
        body = Body().op(b'\x10').index(0, 'make', 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        b = self.object('use', [STRUCT, func(results=[ref(0, False)]), func(results=[I32])], [('result', 2, body)], imports=[('make', 1)])
        provider = self.link([a], '--export=make', output='provider.wasm')
        for partial in (False, True):
            inputs = [a, b]
            options = ['--wrap=make']
            if partial:
                inputs = [self.link(inputs, '-r', *options, output='wrapped.o')]
                options = []
            out = self.link(inputs, '--export=result', '--allow-undefined', *options)
            self.execute(out, imports="{env:{__wrap_make:new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(" + repr(str(provider)) + "))).exports.make}}")

    def test_typed_shared_library_interface(self):
        make = Body().op(b'\x41\x2a\xfb\x00').index(6, 0).end()
        a = self.object('provider', [STRUCT, func(results=[ref(0, False)])], [('make', 1, make)])
        body = Body().op(b'\x10').index(0, 'make', 0).op(b'\xfb\x02').index(6, 1).op(b'\x00').end()
        b = self.object('consumer', [func([I32]), STRUCT, func(results=[ref(1, False)]), func(results=[I32])], [('result', 3, body)], imports=[('make', 2)])
        for partial in (False, True):
            provider_inputs = [self.link([a], '-r', output='provider.o')] if partial else [a]
            provider = self.link(provider_inputs, '--shared', output='provider.so')
            consumer_inputs = [self.link([b], '-r', output='consumer.o')] if partial else [b]
            consumer = self.link([*consumer_inputs, provider], '--shared', '--export=result')
            value = 'i64' if MEMORY64 else 'i32'
            zero = '0n' if MEMORY64 else '0'
            # Instantiate the memory from Wasm to avoid the JS API's differing
            # number/BigInt limits in older and newer memory64 engines.
            memory_module = b'\0asm\x01\0\0\0' + section(5, bytes([1, 4 if MEMORY64 else 0, 2])) + section(7, vec([name('memory') + b'\x02\x00']))
            memory = 'new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(' + str(list(memory_module)) + '))).exports.memory'
            imports = "(()=>{const env={memory:" + memory + ",__indirect_function_table:new WebAssembly.Table({initial:8,element:'anyfunc'}),__memory_base:" + zero + ",__table_base:" + zero + ",__table_base32:0,__stack_pointer:new WebAssembly.Global({value:'" + value + "',mutable:true}," + zero + ")}; const a=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(" + repr(str(provider)) + ")),{env}); return {env:{...env,make:a.exports.make}};})()"
            self.execute(consumer, imports=imports)

    def test_archive_extraction(self):
        make = Body().op(b'\x41\x2a\xfb\x00').index(6, 0).end()
        a = self.object('member', [STRUCT, func(results=[ref(0, False)])], [('make', 1, make)])
        body = Body().op(b'\x10').index(0, 'make', 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        b = self.object('consumer', [STRUCT, func(results=[ref(0, False)]), func(results=[I32])], [('result', 2, body)], imports=[('make', 1)])
        archive = self.dir / 'libgc.a'
        data = a.read_bytes()
        header = f"{'member.o/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        archive.write_bytes(b'!<arch>\n' + header + data + (b'\n' if len(data) % 2 else b''))
        for out in self.roundtrips([b, archive]):
            self.execute(out)

    def test_typed_block_select_and_ref_null_compression(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x02\x63').index(6, 0).op(b'\xd0').index(6, 0).op(b'\xd0').index(6, 0).op(b'\x41\x01\x1c\x01\x63').index(6, 0).op(b'\x0b\xd1\x41\x29\x6a').end()
        obj = self.object('typed-block', [STRUCT, func(results=[I32])], [('result', 1, body)])
        for out in self.roundtrips([pad, obj], '--emit-relocs'):
            self.execute(out)

    def test_address_only_import_normalization_copies_type_dependencies(self):
        addr = Body().op(b'\x41').index(1, 'host', 0).end()
        a = self.object('address', [STRUCT, func(results=[ref(0, False)]), func(results=[I32])], [('address', 2, addr)], imports=[('host', 1)])
        read = Body().op(b'\x10').index(0, 'host', 0).op(b'\x41\x00\xfb\x0b').index(6, 1).end()
        b = self.object('caller', [func([I32]), ARRAY, func(results=[ref(1, False)]), func(results=[I32])], [('result', 3, read)], imports=[('host', 2)])
        make = Body().op(b'\x41\x2a\x41\x01\xfb\x06').index(6, 0).end()
        provider_obj = self.object('provider', [ARRAY, func(results=[ref(0, False)])], [('host', 1, make)])
        provider = self.link([provider_obj], '--export=host', output='provider.wasm')
        for out in self.roundtrips([a, b], '--export=address', '--allow-undefined'):
            self.execute(out, imports="{env:{host:new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(" + repr(str(provider)) + "))).exports.host}}")

    def test_invalid_element_index_is_rejected(self):
        body = Body().op(b'\x41\x00\x41\x00\xfb\x0a').index(6, 0).op(b'\x00\x1a\x41\x2a').end()
        obj = self.object('segment', [ARRAY, func(results=[I32])], [('result', 1, body)])
        self.assertIn('invalid runtime element segment index', self.link([obj], '--export=result', ok=False))

    def test_array_new_elem_keeps_function_alive(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)], elements=[b'\x05\x70\x00'] * 130)
        array = b'\x5e' + ref(0) + b'\x01'
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xd4\x14').index(6, 0).end()
        element = b'\x05' + ref(0) + b'\x01\xd2\x00\x0b'
        obj = self.object('element-array', [func(results=[I32]), array], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)], elements=[element])
        for inputs in ([pad, obj], [obj, pad]):
            for out in self.roundtrips(inputs):
                self.execute(out)
        combined = self.link([pad, obj], '-r', output='first-elements.o')
        combined = self.link([combined], '-r', output='second-elements.o')
        for out in self.roundtrips([combined], '--shared-memory', '--max-memory=131072'):
            self.execute(out)
        zero = '0n' if MEMORY64 else '0'
        value = 'i64' if MEMORY64 else 'i32'
        memory_module = b'\0asm\x01\0\0\0' + section(5, bytes([1, 4 if MEMORY64 else 0, 2])) + section(7, vec([name('memory') + b'\x02\x00']))
        memory = 'new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(' + str(list(memory_module)) + '))).exports.memory'
        for out in self.roundtrips([combined], '--shared'):
            self.execute(out, imports='{env:{memory:' + memory + ',__memory_base:' + zero + ',__table_base:' + zero + ',__table_base32:0,__stack_pointer:new WebAssembly.Global({value:"' + value + '",mutable:true},' + zero + ')}}')
        self.assertIn('--emit-relocs with GC passive elements', self.link([obj], '--export=result', '--emit-relocs', ok=False))

    def test_typed_null_elements_remap(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xd1\x41\x29\x6a').end()
        obj = self.object('null-elements', [STRUCT, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0) + b'\x01\xd0\x00\x0b'])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_constructed_struct_elements(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('struct-elements', [STRUCT, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0, False) + b'\x01\x41\x2a\xfb\x00\x00\x0b'])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_nested_array_elements_and_arithmetic(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
        expr = b'\x41\x28\x41\x02\x6a\xfb\x08\x00\x01\x0b'
        obj = self.object('array-elements', [ARRAY, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0) + b'\x01' + expr])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_i31_element_constants(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).op(b'\xfb\x1d').end()
        obj = self.object('i31-elements', [b'\x5e\x6c\x01', func(results=[I32])], [('result', 1, body)], elements=[b'\x05\x6c\x01\x41\x2a\xfb\x1c\x0b'])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_element_simd_constants(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xfb\x02').index(6, 0).op(b'\x00\xfd\x1b\x00').end()
        expr = b'\xfd\x0c' + bytes([42] + [0] * 15) + b'\xfb\x00\x00\x0b'
        obj = self.object('vector-element', [b'\x5f\x01\x7b\x00', b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0) + b'\x01' + expr])
        for out in self.roundtrips([obj], '--extra-features=simd128'):
            self.execute(out)

    def test_element_extern_any_conversions(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).op(b'\xfb\x16\x6c\xfb\x1d').end()
        expr = b'\x41\x2a\xfb\x1c\xfb\x1b\xfb\x1a\x0b'
        obj = self.object('extern-element', [b'\x5e\x6e\x01', func(results=[I32])], [('result', 1, body)], elements=[b'\x05\x6e\x01' + expr])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_element_global_references(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('global-element', [STRUCT, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], global_imports=[('seed', I32 + b'\x00')], elements=[b'\x05' + ref(0) + b'\x01\x23\x00\xfb\x00\x00\x0b'])
        for out in self.roundtrips([obj], '--allow-undefined'):
            self.execute(out, imports='{env:{seed:42}}')
        provider = self.object('global-provider', [], globals=[('seed', I32 + b'\x00', b'\x41\x2a\x0b')])
        for out in self.roundtrips([obj, provider]):
            self.execute(out)

    def test_nested_element_function_references(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 2).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 2).op(b'\xfb\x02').index(6, 1).op(b'\x00\xd4\x14').index(6, 0).end()
        obj = self.object('nested-function', [func(results=[I32]), b'\x5f\x01' + ref(0) + b'\x00', b'\x5e' + ref(1) + b'\x01'], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)], elements=[b'\x05' + ref(1) + b'\x01\xd2\x00\xfb\x00\x01\x0b'])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_element_expression_errors_are_rejected(self):
        for expr, message in ((b'\x41\x01\xfb\x00\x09\x0b', 'invalid element type index'),
                              (b'\x23\x00\x0b', 'invalid element global index'),
                              (b'\x10\x00\x0b', 'unsupported element constant instruction')):
            obj = self.object('bad-expression', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x41\x2a').end())], elements=[b'\x05' + ref(0) + b'\x01' + expr])
            self.assertIn(message, self.link([obj], '--export=result', ok=False))
        output = self.dir / 'out.wasm'
        output.write_bytes(b'keep existing output')
        obj = self.object('wrong-expression-type', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x41\x2a').end())], elements=[b'\x05' + ref(0) + b'\x01\x41\x2a\x0b'])
        self.link([obj], '--export=result', ok=False)
        self.assertEqual(output.read_bytes(), b'keep existing output')
        obj = self.object('mutable-expression', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x41\x2a').end())], global_imports=[('seed', I32 + b'\x01')], elements=[b'\x05' + ref(0) + b'\x01\x23\x00\xfb\x00\x00\x0b'])
        self.link([obj], '--export=result', '--allow-undefined', ok=False)
        self.assertEqual(output.read_bytes(), b'keep existing output')

    def test_passive_elements_imports_wrapping_and_mismatch(self):
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xd4\x14').index(6, 0).end()
        obj = self.object('element-import', [func(results=[I32]), b'\x5e' + ref(0) + b'\x01'], [('result', 0, body)], imports=[('hidden', 0)], elements=[b'\x05' + ref(0) + b'\x01\xd2\x00\x0b'])
        provider = self.object('provider', [func(results=[I32])], [('hidden', 0, Body().op(b'\x41\x01').end()), ('__wrap_hidden', 0, Body().op(b'\x41\x2a').end())])
        for out in self.roundtrips([obj, provider], '--wrap=hidden'):
            self.execute(out)
        archive = self.dir / 'libelements.a'
        data = provider.read_bytes()
        header = f"{'member.o/':<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        archive.write_bytes(b'!<arch>\n' + header + data + (b'\n' if len(data) % 2 else b''))
        for out in self.roundtrips([obj, archive], '--wrap=hidden'):
            self.execute(out)
        mismatch = self.object('mismatch', [func([I32], [I32])], [('hidden', 0, Body().op(b'\x20\x00').end())])
        self.assertIn('function signature mismatch', self.link([obj, mismatch], '--export=result', '--fatal-warnings', ok=False))
        out = self.link([obj, mismatch], '--export=result')
        self.execute(out, "(()=>{try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?42:'wrong error'}})()")

    def test_passive_elements_table_init(self):
        body = Body().op(b'\x41\x00\x41\x00\x41\x01\xfc\x0c').data_index(0).index(20, 'custom', 0).op(b'\x41\x00\x11').index(6, 0).index(20, 'custom', 0).end()
        # The legacy passive function-index form is normalized to expressions.
        obj = self.object('table-init', [func(results=[I32])], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)], tables=[('custom', b'\x70\x00\x01')], elements=[b'\x01\x00\x01\x00'])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_array_init_elem_and_independent_drop(self):
        body = Body(b'\x01\x01\x63').index(6, 1).op(b'\xfc\x0d').data_index(0).op(b'\x41\x01\xfb\x07').index(6, 1).op(b'\x22\x00\x41\x00\x41\x00\x41\x01\xfb\x13').index(6, 1).data_index(1).op(b'\xfc\x0d').data_index(1).op(b'\x20\x00\x41\x00\xfb\x0b').index(6, 1).op(b'\xd4\x14').index(6, 0).end()
        element = b'\x05' + ref(0) + b'\x01\xd2\x00\x0b'
        obj = self.object('init-elements', [func(results=[I32]), b'\x5e' + ref(0) + b'\x01'], [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)], elements=[element] * 2)
        for out in self.roundtrips([obj]):
            self.execute(out, "(()=>{const n=e.result();try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()")

    def test_element_indices_are_padded_and_nonoverlapping(self):
        for operand, message in ((b'\x00', 'padded five-byte'), (b'\x81\x80\x80\x80\x00', 'invalid runtime element')):
            body = Body().op(b'\xfc\x0d' + operand + b'\x41\x2a').end()
            obj = self.object('bad-element', [func(results=[I32])], [('result', 0, body)], elements=[b'\x05\x70\x00'])
            self.assertIn(message, self.link([obj], '--export=result', ok=False))
        body = Body().op(b'\xfc\x0d').index(6, 0).op(b'\x41\x2a').end()
        obj = self.object('overlap-element', [func(results=[I32])], [('result', 0, body)], elements=[b'\x05\x70\x00'])
        self.assertIn('overlaps a relocation', self.link([obj], '--export=result', ok=False))
        body = Body().op(b'\xfc\x0d').data_index(0).op(b'\x41\x2a').end()
        obj = self.object('declarative-element', [func(results=[I32])], [('result', 0, body)], elements=[b'\x03\x00\x00'])
        self.assertIn('require passive element', self.link([obj], '--export=result', ok=False))

    def test_array_new_data_preserves_segment_identity(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)], data=[b'\x00' * 4] * 130)
        body = Body().op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
        obj = self.object('data-array', [ARRAY, func(results=[I32])], [('result', 1, body)], data=[b'\x2a\x00\x00\x00'], active_data=[b'\xff' * 4, b'\x00' * 4])
        for inputs in ([pad, obj], [obj, pad]):
            for out in self.roundtrips(inputs):
                self.execute(out)
        for out in self.roundtrips([pad, obj], '--shared-memory', '--max-memory=131072'):
            self.execute(out)
        zero = '0n' if MEMORY64 else '0'
        memory_module = b'\0asm\x01\0\0\0' + section(5, bytes([1, 4 if MEMORY64 else 0, 2])) + section(7, vec([name('memory') + b'\x02\x00']))
        memory = 'new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(' + str(list(memory_module)) + '))).exports.memory'
        for out in self.roundtrips([pad, obj], '--shared'):
            value = 'i64' if MEMORY64 else 'i32'
            self.execute(out, imports='{env:{memory:' + memory + ',__memory_base:' + zero + ',__table_base:' + zero + ',__table_base32:0,__stack_pointer:new WebAssembly.Global({value:"' + value + '",mutable:true},' + zero + ')}}')
        self.assertIn('--emit-relocs with GC passive data', self.link([obj], '--export=result', '--emit-relocs', ok=False))

    def test_passive_data_bulk_memory(self):
        pointer = bytes([0x42 if MEMORY64 else 0x41, 0])
        body = Body().op(pointer + b'\x41\x00\x41\x04\xfc\x08').data_index(0).op(b'\x00' + pointer + b'\x28\x02\x00').end()
        obj = self.object('memory-init', [func(results=[I32])], [('result', 0, body)], data=[b'\x2a\x00\x00\x00'])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_array_init_data_and_drop(self):
        # Keep an array in a typed local, initialize it from bytes, then drop
        # the segment. A second invocation must trap, even after partial linking.
        body = Body(b'\x01\x01\x63').index(6, 0).op(b'\xfc\x09').data_index(0).op(b'\x41\x01\xfb\x07').index(6, 0).op(b'\x22\x00\x41\x00\x41\x00\x41\x01\xfb\x12').index(6, 0).data_index(1).op(b'\xfc\x09').data_index(1).op(b'\x20\x00\x41\x00\xfb\x0b').index(6, 0).end()
        obj = self.object('init-data', [ARRAY, func(results=[I32])], [('result', 1, body)], data=[b'\x2a\x00\x00\x00'] * 2)
        for out in self.roundtrips([obj]):
            self.execute(out, "(()=>{const n=e.result();try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()")

    def test_runtime_data_indices_are_validated(self):
        for operand, message in ((b'\x00', 'padded five-byte'), (b'\x81\x80\x80\x80\x00', 'invalid runtime data')):
            body = Body().op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).op(operand).op(b'\x1a\x41\x2a').end()
            obj = self.object('bad-data', [ARRAY, func(results=[I32])], [('result', 1, body)], data=[b'\x00' * 4])
            self.assertIn(message, self.link([obj], '--export=result', ok=False))
        body = Body().op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(0).op(b'\x1a\x41\x2a').end()
        obj = self.object('active-data', [ARRAY, func(results=[I32])], [('result', 1, body)], active_data=[b'\x00' * 4])
        self.assertIn('require passive data', self.link([obj], '--export=result', ok=False))
        body = Body().op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).index(6, 0).op(b'\x1a\x41\x2a').end()
        obj = self.object('overlap-data', [ARRAY, func(results=[I32])], [('result', 1, body)], data=[b'\x00' * 4])
        self.assertIn('overlaps a relocation', self.link([obj], '--export=result', ok=False))

    def test_branch_cast_remaps_both_heap_types(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x02\x63').index(6, 0).op(b'\xd0').index(6, 0).op(b'\xfb\x18\x03\x00\x6e').index(6, 0).op(b'\x00\x0b\xd1\x41\x29\x6a').end()
        obj = self.object('branch-cast', [STRUCT, func(results=[I32])], [('result', 1, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)

    def test_array_copy_remaps_both_type_operands(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body(b'\x01\x02\x63').index(6, 0)
        body.op(b'\x41\x2a\x41\x01\xfb\x06').index(6, 0).op(b'\x21\x00')
        body.op(b'\x41\x00\x41\x01\xfb\x06').index(6, 0).op(b'\x21\x01')
        body.op(b'\x20\x01\x41\x00\x20\x00\x41\x00\x41\x01\xfb\x11').index(6, 0).index(6, 0)
        body.op(b'\x20\x01\x41\x00\xfb\x0b').index(6, 0).end()
        obj = self.object('array-copy', [ARRAY, func(results=[I32])], [('result', 1, body)])
        for out in self.roundtrips([pad, obj]):
            self.execute(out)


if __name__ == '__main__':
    unittest.main()
