#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""GC/typed-reference object contract tests; use Node 22+ (NODE override).

DWARF regressions also require clang and llvm-dwarfdump (CLANG/LLVM_DWARFDUMP).

These binary fixtures use standard linking metadata and padded type relocations.
LLVM's object reader does not yet accept GC types, so assertions use executable
results and Node's independent validation, not LLD parity.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').resolve())
NODE = os.environ.get('NODE', 'node')
DWARFDUMP = os.environ.get('LLVM_DWARFDUMP', 'llvm-dwarfdump')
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


def sections(path):
    stream = iter(path.read_bytes()[8:])
    def uint():
        value, shift = 0, 0
        while True:
            byte = next(stream)
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7
    while True:
        kind = next(stream, None)
        if kind is None:
            return
        yield kind, bytes(next(stream) for _ in range(uint()))


def vec(items):
    return leb(len(items)) + b''.join(items)


def ref(index, nullable=True):
    return bytes([0x63 if nullable else 0x64]) + signed(index)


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
        return self.op(leb(index))


class GcTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-gc-')
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def object(self, label, types, functions=(), imports=(), globals=(), global_imports=(), tables=(), constructors=(), data=(), active_data=(), elements=(), offsets=(), modern=True):
        parts = [section(1, vec(types))]
        imp = [name('env') + name(n) + b'\x00' + leb(t) for n, t in imports]
        imp += [name('env') + name(n) + b'\x03' + t for n, t in global_imports]
        if data or active_data:
            imp.append(name('env') + name('__linear_memory') + bytes([2, 4 if MEMORY64 else 0, 0]))
        if imp:
            parts.append(section(2, vec(imp)))
        if functions:
            parts.append(section(3, vec([leb(t) for _, t, _ in functions])))
        if tables:
            parts.append(section(4, vec([t for _, t in tables])))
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
        for i, (n, _) in enumerate(tables):
            symbol(n, 5, i)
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
        if offsets:
            offset_section = len(parts)
            width = 8 if MEMORY64 else 4
            parts.append(section(0, name('offsets') + bytes(width * len(offsets))))
            parts.append(section(0, name('reloc.offsets') + leb(offset_section) + vec([
                bytes([22 if MEMORY64 else 8]) + leb(i * width) + leb(names[symbol]) + signed(addend)
                for i, (symbol, addend) in enumerate(offsets)])))
        if relocations:
            parts.append(section(0, name('reloc.CODE') + leb(code_section) + vec(relocations)))
        features = (['gc', 'reference-types', 'typed-function-references'] if modern else []) + ['atomics', 'bulk-memory'] + (['memory64'] if MEMORY64 else [])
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

    def execute(self, path, expression='e.result()', expected='42', imports='{}'):
        js = "const e=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))," + imports + ").exports; console.log(" + expression + ");"
        p = subprocess.run([NODE, *NODE_FLAGS, '-e', js, str(path)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), expected)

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

    def test_unordered_type_relocations_keep_lookup_and_missing_checks(self):
        body = Body()
        for _ in range(64):
            body.op(b'\x41\x2a\xfb\x00').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00\x1a')
        body.op(b'\x41\x2a').end()
        types = [STRUCT, func(results=[I32])]
        ordered = self.object('ordered-types', types, [('result', 1, body)])
        body.relocs.reverse()
        unordered = self.object('unordered-types', types, [('result', 1, body)])
        expected = self.link([ordered], '--export=result').read_bytes()
        self.assertEqual(self.link([unordered], '--export=result').read_bytes(), expected)
        for obj in [ordered, unordered]:
            for out in self.roundtrips([obj], '--emit-relocs'):
                self.execute(out)
        body.relocs.pop()
        missing = self.object('missing-unordered-type', types, [('result', 1, body)])
        for flags in ([], ['-r']):
            out = self.dir/'out.wasm'
            out.write_bytes(b'previous output')
            self.assertIn('requires a padded R_WASM_TYPE_INDEX_LEB', self.link([missing], *flags, ok=False))
            self.assertEqual(out.read_bytes(), b'previous output')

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
            for out in self.roundtrips(inputs, '--emit-relocs'):
                self.execute(out)
        combined = self.link([pad, obj], '-r', output='first-elements.o')
        combined = self.link([combined], '-r', output='second-elements.o')
        for out in self.roundtrips([combined], '--shared-memory', '--max-memory=131072', '--emit-relocs'):
            self.execute(out)
        zero = '0n' if MEMORY64 else '0'
        value = 'i64' if MEMORY64 else 'i32'
        memory_module = b'\0asm\x01\0\0\0' + section(5, bytes([1, 4 if MEMORY64 else 0, 2])) + section(7, vec([name('memory') + b'\x02\x00']))
        memory = 'new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(' + str(list(memory_module)) + '))).exports.memory'
        for out in self.roundtrips([combined], '--shared', '--emit-relocs'):
            self.execute(out, imports='{env:{memory:' + memory + ',__memory_base:' + zero + ',__table_base:' + zero + ',__table_base32:0,__stack_pointer:new WebAssembly.Global({value:"' + value + '",mutable:true},' + zero + ')}}')
        self.execute(self.link([obj], '--export=result', '--emit-relocs'))

    def test_typed_null_elements_remap(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xd1\x41\x29\x6a').end()
        obj = self.object('null-elements', [STRUCT, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0) + b'\x01\xd0\x00\x0b'])
        for out in self.roundtrips([pad, obj], '--emit-relocs'):
            self.execute(out)

    def test_constructed_struct_elements(self):
        pad = self.object('padding', [func([I32] * n) for n in range(70)])
        body = Body().op(b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
        obj = self.object('struct-elements', [STRUCT, b'\x5e' + ref(0) + b'\x01', func(results=[I32])], [('result', 2, body)], elements=[b'\x05' + ref(0, False) + b'\x01\x41\x2a\xfb\x00\x00\x0b'])
        for out in self.roundtrips([pad, obj], '--emit-relocs'):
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
        for out in self.roundtrips([obj], '--allow-undefined', '--emit-relocs'):
            self.execute(out, imports='{env:{seed:42}}')
        provider = self.object('global-provider', [], globals=[('seed', I32 + b'\x00', b'\x41\x2a\x0b')])
        for out in self.roundtrips([obj, provider], '--emit-relocs'):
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
        # Operand/result types and constant-expression mutability are full
        # program verification; reference indices above remain linker checks.
        obj = self.object('wrong-expression-type', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x41\x2a').end())], elements=[b'\x05' + ref(0) + b'\x01\x41\x2a\x0b'])
        self.link([obj], '--export=result')
        valid = subprocess.check_output([NODE, *NODE_FLAGS, '-e',
            'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))',
            str(output)], text=True).strip()
        self.assertEqual(valid, 'false')
        obj = self.object('mutable-expression', [STRUCT, func(results=[I32])], [('result', 1, Body().op(b'\x41\x2a').end())], global_imports=[('seed', I32 + b'\x01')], elements=[b'\x05' + ref(0) + b'\x01\x23\x00\xfb\x00\x00\x0b'])
        # Importing a mutable global needs the mutable-globals feature.
        self.link([obj], '--export=result', '--allow-undefined', '--extra-features=mutable-globals')
        valid = subprocess.check_output([NODE, *NODE_FLAGS, '-e',
            'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))',
            str(output)], text=True).strip()
        self.assertEqual(valid, 'false')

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

    def test_segment_growth_preserves_relocations_and_function_offsets(self):
        pad = self.object('padding', [], data=[b''] * 130, elements=[b'\x05\x70\x00'] * 130)
        for operand in (b'\x00', b'\x80\x00', b'\x80\x80\x00', b'\x80\x80\x80\x00', b'\x80\x80\x80\x80\x00'):
            body = Body().op(b'\xfc\x09' + operand + b'\xfc\x0d' + operand + b'\x10').index(0, 'hidden', 0).op(b'\x1a')
            body.op(b'\x01' * 109)  # Compact input grows across the body-size LEB boundary.
            marker = len(body.data)
            body.op(b'\x41\x2a').end()
            obj = self.object('growth', [func(results=[I32])], [('hidden', 0, Body().op(b'\x41\x07').end()), ('result', 0, body)], data=[b''], elements=[b'\x05\x70\x00'], offsets=[('result', marker)])
            for partial in (False, True):
                inputs = [pad, obj]
                if partial:
                    combined = self.link(inputs, '-r', output='first.o')
                    inputs = [self.link([combined], '-r', output='second.o')]
                for compressed in (False, True):
                    flags = ['--strip-all', '--compress-relocations'] if compressed else []
                    out = self.link(inputs, '--export=result', '--keep-section=offsets', *flags)
                    self.execute(out)
                    parts = list(sections(out))
                    code = next(p for kind, p in parts if kind == 10)
                    offsets = next(p[len(name('offsets')):] for kind, p in parts if kind == 0 and p.startswith(name('offsets')))
                    self.assertEqual(int.from_bytes(offsets, 'little'), code.index(b'\x41\x2a\x0b'))

    def test_segment_growth_preserves_unrelated_dwarf(self):
        source = self.dir / 'debug.c'
        source.write_text('int value = 42; int result(void) { return value; }\n')
        debug = source.with_suffix('.o')
        p = subprocess.run([os.environ.get('CLANG', 'clang'),
                            '--target=wasm64-unknown-unknown' if MEMORY64 else '--target=wasm32-unknown-unknown',
                            '-O1', '-g', '-c', str(source), '-o', str(debug)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        pad = self.object('padding', [], data=[b'x'] * 130)
        body = Body().op(b'\xfc\x09').data_index(0).end()
        growing = self.object('growing', [func()], [('growing', 0, body)], data=[b'x'])

        def addresses(path):
            # LLVM's object reader cannot read declarative elements. Omit that
            # unrelated section only in the inspection copy; DWARF and code
            # payloads (and hence code-section-relative addresses) stay exact.
            inspection = self.dir / 'inspect.wasm'
            inspection.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
                section(kind, payload) for kind, payload in sections(path) if kind != 9))
            path = inspection
            verify = subprocess.run([DWARFDUMP, '--verify', str(path)], capture_output=True, text=True)
            self.assertEqual(verify.returncode, 0, verify.stderr + verify.stdout)
            dump = subprocess.run([DWARFDUMP, '--debug-info', '--debug-line', str(path)],
                                  capture_output=True, text=True, check=True).stdout
            pcs = [int(n, 16) for n in re.findall(r'DW_AT_(?:low|high)_pc\s+\(0x([0-9a-f]+)\)', dump)]
            lines = [int(n, 16) for n in re.findall(r'^0x([0-9a-f]+)\s+\d+\s+\d+', dump, re.MULTILINE)]
            self.assertGreaterEqual(len(pcs), 2, dump)
            self.assertGreaterEqual(len(lines), 2, dump)
            return pcs + lines

        baseline = addresses(self.link([growing, debug], '--export=result', '--export=growing'))
        for partial in (False, True):
            inputs = [pad, growing, debug]
            if partial:
                inputs = [self.link(inputs, '-r', output='debug-combined.o')]
            out = self.link(inputs, '--export=result', '--export=growing')
            self.execute(out)
            # Only the preceding operand grows: every DWARF address moves by
            # exactly one byte, including high_pc and end_sequence boundaries.
            self.assertEqual(addresses(out), [pc + 1 for pc in baseline])

        # Partial linking can put the compact operand and real DWARF in one
        # input. Give its segment a low index instead of changing code sizes.
        joint = self.link([growing, debug], '-r', output='joint.o')
        for partial in (False, True):
            inputs = [pad, joint]
            if partial:
                inputs = [self.link(inputs, '-r', output='joint-again.o')]
            out = self.link(inputs, '--export=result', '--export=growing')
            self.execute(out)
            self.assertEqual(addresses(out), baseline)

    def test_segment_order_protects_external_dwarf_reference(self):
        pad = self.object('padding', [], elements=[b'\x05\x70\x00'] * 130)
        body = Body().op(b'\xfc\x0d').data_index(0).op(b'\x41\x2a').end()
        obj = self.object('growing', [func(results=[I32])], [('result', 0, body)], elements=[b'\x05\x70\x00'])
        debug = self.object('external_debug', [func(results=[I32])], imports=[('result', 0)], offsets=[('result', 0)])
        # Use an external function-offset relocation in a retained debug section.
        debug.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
            section(kind, payload.replace(name('reloc.offsets'), name('reloc..debug_test'), 1)
                    if payload.startswith(name('reloc.offsets')) else
                    name('.debug_test') + payload[len(name('offsets')):]
                    if payload.startswith(name('offsets')) else payload)
            for kind, payload in sections(debug)))
        for partial in (False, True):
            inputs = [pad, obj, debug]
            if partial:
                inputs = [self.link(inputs, '-r', output='external.o')]
            out = self.link(inputs, '--export=result')
            self.execute(out)
            code = next(p for kind, p in sections(out) if kind == 10)
            self.assertIn(bytes(body.data), code)
        self.execute(self.link([pad, obj, debug], '--export=result', '--strip-debug'))

    def test_segment_order_preserves_dwarf_and_data_identity(self):
        pad = self.object('padding', [], elements=[b'\x05\x70\x00'] * 130, data=[b'\x00' * 4] * 130,
                          active_data=[b'active'])
        body = Body().op(b'\xfc\x0d').data_index(0).op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
        obj = self.object('debug', [ARRAY, func(results=[I32])], [('result', 1, body)],
                          elements=[b'\x05\x70\x00'], data=[b'\x2a\x00\x00\x00'])
        obj.write_bytes(obj.read_bytes() + section(0, name('.debug_test')))
        for partial in (False, True):
            inputs = [pad, obj]
            if partial:
                inputs = [self.link(inputs, '-r', output='debug.o')]
            out = self.link(inputs, '--export=result')
            self.execute(out)
            code = next(p for kind, p in sections(out) if kind == 10)
            self.assertEqual(code, b'\x01' + blob(body.data))
            self.assertIn(name('.debug_test'), out.read_bytes())
        self.execute(self.link([pad, obj], '--export=result', '--strip-debug'))
        combined = self.link([pad, obj], '-r', '--strip-debug', output='stripped.o')
        self.execute(self.link([combined], '--export=result'))
        self.execute(self.link([obj], '--export=result'))  # No growth: debug is retained.

    def test_segment_order_rejects_infeasible_dwarf_widths(self):
        for element in (False, True):
            objects = []
            for i in range(129):
                body = Body().op(b'\xfc\x0d' if element else b'\xfc\x09').data_index(0).op(b'\x41\x2a').end()
                obj = self.object(f'debug{i}', [func(results=[I32])], [(f'f{i}', 0, body)],
                                  elements=[b'\x05\x70\x00'] if element else [],
                                  data=[] if element else [b'x'])
                obj.write_bytes(obj.read_bytes() + section(0, name('.debug_test')))
                objects.append(obj)
            for partial in (False, True):
                flags = ['-r'] if partial else []
                # 128 distinct one-byte indices fit; 129 cannot fit in any order.
                self.link(objects[:128], '--export-all', *flags)
                self.assertIn('retained DWARF', self.link(objects, '--export-all', *flags, ok=False))
            self.execute(self.link(objects, '--export-all', '--strip-debug'), 'e.f128()')

    def test_unavoidable_growth_with_real_dwarf(self):
        def debug_object(label, count):
            source = self.dir / (label + '.c')
            # Replace equal-sized inline-assembly NOPs after compilation, so
            # Clang's real line program and function ranges are initially exact.
            asm = '\\n'.join(['nop'] * (3 * count))
            source.write_text(f'int {label}(void) {{ __asm__ volatile("{asm}"); return 42; }}\n')
            compiled = source.with_suffix('.o')
            subprocess.run([os.environ.get('CLANG', 'clang'),
                            '--target=wasm64-unknown-unknown' if MEMORY64 else '--target=wasm32-unknown-unknown',
                            '-O1', '-gdwarf-4', '-c', str(source), '-o', str(compiled)], check=True, capture_output=True)
            literals = self.object(label + '-data', [], data=[b'x'] * count, modern=False)
            obj = self.link([compiled, literals], '-r', output=label + '-debug.o')
            nop_bytes = b'\x01' * (3 * count)
            drops = b''.join(b'\xfc\x09' + leb(i) for i in range(count))
            self.assertEqual(len(nop_bytes), len(drops))
            parts = list(sections(obj))
            code = next(payload for kind, payload in parts if kind == 10)
            self.assertEqual(code.count(nop_bytes), 1)
            obj.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
                section(kind, payload.replace(nop_bytes, drops, 1) if kind == 10 else payload)
                for kind, payload in parts))
            return obj

        padding = debug_object('padding', 128)
        result = debug_object('result', 1)
        for obj, label in ((padding, 'padding'), (result, 'result')):
            out = self.link([obj], '--export=' + label)
            self.execute(out, 'e.' + label + '()')
            verify = subprocess.run([DWARFDUMP, '--verify', str(out)], capture_output=True, text=True)
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            if label == 'result':
                dump = subprocess.run([DWARFDUMP, '--debug-info', '--debug-line', str(out)],
                                      check=True, capture_output=True, text=True).stdout
                low = [int(n, 16) for n in re.findall(r'DW_AT_low_pc\s+\(0x([0-9a-f]+)\)', dump)]
                high = [int(n, 16) for n in re.findall(r'DW_AT_high_pc\s+\(0x([0-9a-f]+)\)', dump)]
                lines = [int(n, 16) for n in re.findall(r'^0x([0-9a-f]+)\s+\d+\s+\d+', dump, re.MULTILINE)]
                self.assertTrue(low and high and lines, dump)
                self.assertEqual(high[0] - low[0], 7)
                self.assertEqual(max(lines) - min(lines), 6)
        for flags in ([], ['-r']):
            destination = self.dir / 'protected.wasm'
            destination.write_bytes(b'preserve existing output')
            message = self.link([padding, result], '--export=padding', '--export=result', *flags,
                                output=destination.name, ok=False)
            self.assertIn(str(result), message)
            self.assertIn('function 0', message)
            self.assertIn('(7 -> 8 bytes)', message)
            self.assertIn('retained DWARF', message)
            self.assertEqual(destination.read_bytes(), b'preserve existing output')
        out = self.link([padding, result], '--export=padding', '--export=result', '--strip-debug')
        self.execute(out, 'e.padding()+e.result()', expected='84')
        code = next(payload for kind, payload in sections(out) if kind == 10)
        self.assertIn(b'\x00\xfc\x09\x80\x01\x41\x2a\x0b', code)

    def test_element_indices_are_valid_and_nonoverlapping(self):
        for operand, message in ((b'\x01', 'invalid runtime element'), (b'\x81\x80\x80\x80\x00', 'invalid runtime element')):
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
        self.execute(self.link([obj], '--export=result', '--emit-relocs'))

    def test_passive_data_bulk_memory(self):
        pointer = bytes([0x42 if MEMORY64 else 0x41, 0])
        body = Body().op(pointer + b'\x41\x00\x41\x04\xfc\x08').data_index(0).op(b'\x00' + pointer + b'\x28\x02\x00').end()
        obj = self.object('memory-init', [func(results=[I32])], [('result', 0, body)], data=[b'\x2a\x00\x00\x00'])
        for out in self.roundtrips([obj]):
            self.execute(out)

    def test_core_passive_data_without_gc_features(self):
        pointer = bytes([0x42 if MEMORY64 else 0x41, 0])
        body = Body().op(pointer + b'\x41\x00\x41\x04\xfc\x08').data_index(0).op(b'\x00\xfc\x09').data_index(0).op(pointer + b'\x28\x02\x00').end()
        pad = self.object('padding', [], data=[b'\x00' * 4] * 130, modern=False)
        obj = self.object('core-data', [func(results=[I32])], [('result', 0, body)],
                          data=[b'\x2a\x00\x00\x00'], modern=False)
        for features in (True, False):
            if not features:
                for path in (pad, obj):
                    path.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
                        section(kind, payload) for kind, payload in sections(path)
                        if not (kind == 0 and payload.startswith(name('target_features')))))
            for out in self.roundtrips([pad, obj]):
                self.execute(out, "(()=>{const n=e.result();try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()")
        bad = self.object('bad-core-data', [func()], [('bad', 0, Body().op(b'\xfc\x09\x01').end())],
                          data=[b'x'], modern=False)
        for flags in ([], ['-r']):
            self.assertIn('invalid runtime data segment index', self.link([bad], *flags, ok=False))
        obj.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
            section(kind, payload) for kind, payload in sections(obj) if kind != 12))
        for flags in ([], ['-r']):
            self.assertIn('require a data count section', self.link([obj], *flags, ok=False))

    def test_retained_runtime_data_metadata(self):
        source = self.dir / 'addressable.c'
        source.write_text('int value=21; int *ptr=&value; int result(void){return *ptr*2;}\n')
        addressable = source.with_suffix('.o')
        subprocess.run([os.environ.get('CLANG', 'clang'),
                        '--target=wasm64-unknown-unknown' if MEMORY64 else '--target=wasm32-unknown-unknown',
                        '-O1', '-fPIC', '-c', str(source), '-o', str(addressable)], check=True, capture_output=True)
        pad = self.object('padding', [], data=[b'zero'] * 130, modern=False)
        pointer = bytes([0x42 if MEMORY64 else 0x41, 0])
        body = Body().op(pointer + b'\x41\x00\x41\x04\xfc\x08').data_index(0).op(b'\x00' + pointer + b'\x28\x02\x00').end()
        literal = self.object('literal', [func(results=[I32])], [('literal', 0, body)],
                              data=[b'\x2a\x00\x00\x00'], modern=False)
        zero = '0n' if MEMORY64 else '0'
        value = 'i64' if MEMORY64 else 'i32'
        memory_module = b'\0asm\x01\0\0\0' + section(5, bytes([1, 4 if MEMORY64 else 0, 2])) + section(7, vec([name('memory') + b'\x02\x00']))
        memory = 'new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(' + str(list(memory_module)) + '))).exports.memory'
        imports = '{env:{memory:' + memory + ',__memory_base:' + zero + ',__table_base:' + zero + ',__table_base32:0,__stack_pointer:new WebAssembly.Global({value:"' + value + '",mutable:true},' + zero + ')}}'
        for partial in (False, True):
            inputs = [pad, literal, addressable]
            if partial:
                inputs = [self.link(inputs, '-r', output='retained-data.o')]
            for pic in (False, True):
                for compressed in (False, True):
                    flags = (['--pie'] if pic else []) + (['--compress-relocations', '--strip-all'] if compressed else [])
                    out = self.link(inputs, '--export=result', '--export=literal', '--emit-relocs', *flags)
                    self.execute(out, '(e.__wasm_apply_data_relocs?.(),e.result()+e.literal())', expected='84', imports=imports)
                    # LLVM independently checks metadata counts and relocation
                    # coordinates, including DATA relocations after passive data.
                    dump = subprocess.run(['llvm-readobj', '--relocations', '--symbols', str(out)], capture_output=True, text=True)
                    self.assertEqual(dump.returncode, 0, dump.stderr)
                    self.assertIn('R_WASM_MEMORY_ADDR', dump.stdout)
                    yaml = subprocess.run(['obj2yaml', str(out)], capture_output=True, text=True)
                    self.assertEqual(yaml.returncode, 0, yaml.stderr)
                    # The addressable symbols must not point into any of the
                    # 131 application-owned passive segments.
                    indices = [int(n) for n in re.findall(r'^\s+Segment:\s+(\d+)', yaml.stdout, re.MULTILINE)]
                    self.assertTrue(indices, yaml.stdout)
                    self.assertTrue(all(index >= 131 for index in indices), yaml.stdout)
        for flags in ([], ['--pie']):
            out = self.link([literal], '--export=literal', '--emit-relocs', '--initial-memory=131072', *flags)
            self.execute(out, 'e.literal()', imports=imports)
            dump = subprocess.run(['llvm-readobj', '--relocations', '--symbols', str(out)], capture_output=True, text=True)
            self.assertEqual(dump.returncode, 0, dump.stderr)

    def test_core_passive_elements_without_gc_features(self):
        pad_body = Body().op(b'\xfc\x0d').data_index(0).end()
        pad = self.object('padding', [func()], [('padding', 0, pad_body)],
                          elements=[b'\x01\x00\x00'] * 130, modern=False)
        # Leave room after the last operand for LLVM's conservative five-byte
        # relocation bounds check, even when the operand itself is compressed.
        body = Body().op(b'\x41\x00\x41\x00\x41\x01\xfc\x0c').data_index(0).index(20, 'dispatch', 0).op(b'\xfc\x0d').data_index(0).op(b'\x41\x00\x11').index(6, 0).index(20, 'dispatch', 0).op(b'\x01' * 4).end()
        obj = self.object('core-elements', [func(results=[I32])],
                          [('hidden', 0, Body().op(b'\x41\x2a').end()), ('result', 0, body)],
                          tables=[('dispatch', b'\x70\x00\x01')], elements=[b'\x01\x00\x01\x00'], modern=False)
        for features in (True, False):
            if not features:
                for path in (pad, obj):
                    path.write_bytes(b'\0asm\x01\0\0\0' + b''.join(
                        section(kind, payload) for kind, payload in sections(path)
                        if not (kind == 0 and payload.startswith(name('target_features')))))
            for retained in (False, True):
                flags = ['--emit-relocs'] if retained else []
                for out in self.roundtrips([pad, obj], '--export=padding', *flags):
                    self.execute(out, "(()=>{const n=e.result();try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()")
                    elements = next(p for kind, p in sections(out) if kind == 9)
                    # Compact function-list encoding saves the ref.func/end
                    # bytes, while hidden's index shifts past exported padding.
                    self.assertEqual(elements, leb(131) + b'\x01\x00\x00' * 130 + b'\x01\x00\x01\x01')
                    if retained:
                        dump = subprocess.run(['llvm-readobj', '--relocations', '--symbols', str(out)], capture_output=True, text=True)
                        self.assertEqual(dump.returncode, 0, dump.stderr)
                        self.assertIn('Name: hidden', dump.stdout)
                        self.assertIn('R_WASM_TABLE_NUMBER_LEB', dump.stdout)
                        self.assertIn('R_WASM_TYPE_INDEX_LEB', dump.stdout)
        bad = self.object('bad-core-element', [func()], [('bad', 0, Body().op(b'\xfc\x0d\x01').end())],
                          elements=[b'\x01\x00\x00'], modern=False)
        for flags in ([], ['-r']):
            self.assertIn('invalid runtime element segment index', self.link([bad], *flags, ok=False))

    def test_array_init_data_and_drop(self):
        # Keep an array in a typed local, initialize it from bytes, then drop
        # the segment. A second invocation must trap, even after partial linking.
        body = Body(b'\x01\x01\x63').index(6, 0).op(b'\xfc\x09').data_index(0).op(b'\x41\x01\xfb\x07').index(6, 0).op(b'\x22\x00\x41\x00\x41\x00\x41\x01\xfb\x12').index(6, 0).data_index(1).op(b'\xfc\x09').data_index(1).op(b'\x20\x00\x41\x00\xfb\x0b').index(6, 0).end()
        obj = self.object('init-data', [ARRAY, func(results=[I32])], [('result', 1, body)], data=[b'\x2a\x00\x00\x00'] * 2)
        for out in self.roundtrips([obj]):
            self.execute(out, "(()=>{const n=e.result();try{e.result();return 'missing trap'}catch(x){return x instanceof WebAssembly.RuntimeError?n:'wrong error'}})()")

    def test_runtime_data_indices_are_validated(self):
        for operand, message in ((b'\x01', 'invalid runtime data'), (b'\x81\x80\x80\x80\x00', 'invalid runtime data')):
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
