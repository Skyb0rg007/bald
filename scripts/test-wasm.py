#!/usr/bin/env python3
"""Differential wasm32 integration tests. Requires clang, llvm-ar, wasm-ld, Node.

Usage: python3 scripts/test-wasm.py [path/to/bald-wasm]
The default binary is target/debug/bald-wasm. No timing assumptions.
"""
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').resolve())
CLANG = os.environ.get('CLANG', 'clang')
LLD = os.environ.get('WASM_LD', 'wasm-ld')
AR = os.environ.get('LLVM_AR', 'llvm-ar')
NODE = os.environ.get('NODE', 'node')
for tool in [BINARY, CLANG, LLD, AR, NODE]:
    if not shutil.which(tool):
        raise SystemExit(f'Required test tool not found: {tool}')


def run(*args, ok=True):
    command = [str(a) for a in args]
    if command[0] == BINARY:
        command[1:1] = shlex.split(os.environ.get('BALD_WASM_ARGS', ''))
    p = subprocess.run(command, capture_output=True, text=True)
    if ok and p.returncode:
        raise AssertionError(f'{args}:\n{p.stdout}\n{p.stderr}')
    return p


class WasmTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-wasm-test-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def obj(self, name, source, *flags):
        c = self.dir / (name + '.c')
        c.write_text(source)
        o = c.with_suffix('.o')
        run(CLANG, '--target=wasm32-unknown-unknown', '-O1', '-ffunction-sections',
            '-fdata-sections', '-c', c, '-o', o, *flags)
        return o

    def link(self, objects, *flags, linker=BINARY):
        out = self.dir / ('bald.wasm' if linker == BINARY else 'lld.wasm')
        run(linker, '--no-entry', *flags, *objects, '-o', out)
        return out

    def execute(self, path, expression, imports='{}'):
        js = '''const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(bytes)) throw Error('invalid module');
const m = new WebAssembly.Module(bytes);
const e = new WebAssembly.Instance(m, IMPORTS).exports;
console.log(JSON.stringify(EXPRESSION));'''.replace('IMPORTS', imports).replace('EXPRESSION', expression)
        return json.loads(run(NODE, '-e', js, path).stdout)

    def compare(self, objects, flags, expression, expected, imports='{}'):
        for linker in (BINARY, LLD):
            out = self.link(objects, *flags, linker=linker)
            self.assertEqual(self.execute(out, expression, imports), expected)

    def test_cross_object_calls_data_and_bss(self):
        a = self.obj('a', 'extern int value; extern int twice(int); int zero; int result(void) { zero = twice(value); return zero; }')
        b = self.obj('b', 'int value = 21; int twice(int x) { return x * 2; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_function_pointer_type_and_table_relocations(self):
        a = self.obj('a', 'extern int twice(int); int (*ptr)(int) = twice; int result(int x) { return ptr(x); }')
        b = self.obj('b', 'int twice(int x) { return x*2; }')
        self.compare([a, b], ['--export=result'], 'e.result(21)', 42)

    def test_stack_and_data_pointer_addend(self):
        a = self.obj('a', 'extern int sum(int*); int result(void) { int x[3] = {10,20,12}; return sum(x); }')
        b = self.obj('b', 'int sum(int *x) { return x[0]+x[1]+x[2]; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_lazy_archive_transitive_and_unused_member(self):
        a = self.obj('a', 'extern int middle(void); int result(void) { return middle(); }')
        b = self.obj('b', 'extern int last(void); int middle(void) { return last(); }')
        c = self.obj('long_archive_member_name', 'int last(void) { return 42; }')
        d = self.obj('unused', 'extern int missing(void); int unused(void) { return missing(); }')
        archive = self.dir / 'libhelpers.a'
        run(AR, 'rcs', archive, d, c, b)
        self.compare([a, archive], ['--export=result'], 'e.result()', 42)

    def test_shared_bsd_and_thin_archives(self):
        a = self.obj('a', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('helper_with_a_long_member_name', 'int helper(void) { return 42; }')
        for style, flags in [('bsd', ['--format=bsd', 'rcs']), ('thin', ['rcsT'])]:
            archive = self.dir / (style+'.a')
            run(AR, *flags, archive, b)
            self.compare([a, archive], ['--export=result'], 'e.result()', 42)

    def test_shared_archive_pool(self):
        a = self.obj('a', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('b', 'int helper(void) { return 42; }')
        archive = self.dir / 'many.a'
        # Repeated inactive members exercise the shared archive fan-out without
        # requiring a large compiler workload. Only one helper is extracted.
        run(AR, 'qc', archive, *([b]*70))
        for threads in [1, 2]:
            out = self.link([a,archive], '--export=result', '--threads='+str(threads))
            self.assertEqual(self.execute(out,'e.result()'),42)

    def test_dead_undefined_reference_is_discarded(self):
        a = self.obj('a', 'extern int missing(void); int dead(void) { return missing(); } int result(void) { return 42; }')
        self.compare([a], ['--export=result'], 'e.result()', 42)
        p = run(BINARY, '--no-entry', '--no-gc-sections', '--export=result', a, '-o', self.dir/'fail.wasm', ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('undefined symbol: missing', p.stderr)

    def test_imports(self):
        a = self.obj('a', 'extern int host(int); int result(void) { return host(21); }')
        self.compare([a], ['--export=result', '--allow-undefined'], 'e.result()', 42, '{env: {host: x => x*2}}')

    def test_explicit_import_module_and_wasi_call(self):
        a = self.obj('a', '__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit"))) extern void leave(int); void result(void) { leave(42); }')
        for linker in (BINARY, LLD):
            out = self.link([a], '--export=result', linker=linker)
            self.assertEqual(self.execute(out, '(() => { try { e.result(); } catch (x) { return x.code; } })()', '{wasi_snapshot_preview1: {proc_exit: code => {throw {code};}}}'), 42)

    def test_export_attribute(self):
        a = self.obj('a', '__attribute__((export_name("answer"))) int result(void) { return 42; }')
        self.compare([a], [], 'e.answer()', 42)

    def test_weak_resolution(self):
        a = self.obj('a', '__attribute__((weak)) int value(void) { return 1; } int result(void) { return value(); }')
        b = self.obj('b', 'int value(void) { return 42; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_constructor_dispatch(self):
        a = self.obj('a', 'volatile int x; __attribute__((constructor)) void init(void) { x+=42; } int result(void) { return x; }')
        self.compare([a], ['--export=result', '--export=__wasm_call_ctors'], '(e.__wasm_call_ctors(), e.result())', 42)

    def test_data_export_and_initial_memory(self):
        a = self.obj('a', 'int value = 42;')
        self.compare([a], ['--export=value', '--initial-memory=196608'], '[new Int32Array(e.memory.buffer)[e.value.value/4], e.memory.buffer.byteLength]', [42, 196608])

    def test_default_entry_is_exported(self):
        a = self.obj('a', 'int _start(void) { return 42; }')
        out = self.dir / 'entry.wasm'
        run(BINARY, a, '-o', out)
        self.assertEqual(self.execute(out, 'e._start()'), 42)

    def test_duplicate_and_signature_errors_preserve_output(self):
        a = self.obj('a', 'int value(void) { return 42; }')
        b = self.obj('b', 'int value(void) { return 1; }')
        c = self.obj('c', 'extern int value(int); int result(void) { return value(1); }')
        out = self.dir/'output.wasm'
        out.write_bytes(b'keep me')
        for inputs, expected in [([a,b], 'duplicate symbol'), ([a,c], 'function signature mismatch')]:
            p = run(BINARY, '--no-entry', *inputs, '-o', out, ok=False)
            self.assertNotEqual(p.returncode, 0, f"expected {expected}: {p.stderr}")
            self.assertIn(expected, p.stderr)
            self.assertEqual(out.read_bytes(), b'keep me')

    def test_response_files_and_library_search(self):
        a = self.obj('input with spaces', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('b', 'int helper(void) { return 42; }')
        run(AR, 'rcs', self.dir/'libhelper.a', b)
        out = self.dir/'response.wasm'
        rsp = self.dir/'args.rsp'
        rsp.write_text(f'--no-entry --export=result "{a}" -L "{self.dir}" -lhelper -o "{out}"')
        run(BINARY, '@'+str(rsp))
        self.assertEqual(self.execute(out,'e.result()'),42)

    def test_clang_driver(self):
        c = self.dir/'driver.c'
        c.write_text('int result(void) { return 42; }')
        out = self.dir/'driver.wasm'
        run(CLANG, '--target=wasm32-unknown-unknown', '-nostdlib', '-fuse-ld='+BINARY,
            '-Wl,--no-entry', '-Wl,--export=result', c, '-o', out)
        self.assertEqual(self.execute(out,'e.result()'),42)

    def test_real_wasi_runtime(self):
        a = self.obj('wasi', r'''typedef unsigned int u32;
struct iovec { const char *ptr; u32 len; };
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern u32 fd_write(u32, const struct iovec*, u32, u32*);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void proc_exit(u32);
void _start(void) {
    struct iovec v = {"hello from bald wasm\n", 21};
    u32 written = 0;
    u32 error = fd_write(1, &v, 1, &written);
    proc_exit(error || written != 21);
}''')
        js = '''const fs = require('fs'); const {WASI} = require('wasi');
const wasi = new WASI({version: 'preview1', args: [], env: {}, returnOnExit: true});
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const instance = new WebAssembly.Instance(module, {wasi_snapshot_preview1: wasi.wasiImport});
process.exitCode = wasi.start(instance);'''
        for linker in (BINARY, LLD):
            out = self.dir / 'wasi.wasm'
            run(linker, a, '-o', out)
            self.assertEqual(run(NODE, '-e', js, out).stdout, 'hello from bald wasm\n')

    def test_data_addends_and_alignment(self):
        a = self.obj('a', 'extern int array[4]; int *p = &array[2]; int result(void) { return *p; }')
        b = self.obj('b', '__attribute__((aligned(64))) int array[4] = {1,2,42,4};')
        self.compare([a,b], ['--export=result'], 'e.result()', 42)

    def test_function_address_in_code(self):
        a = self.obj('a', 'extern int apply(int (*)(int)); extern int twice(int); int result(void) { return apply(twice); }')
        b = self.obj('b', 'int twice(int x) { return x*2; } int apply(int (*f)(int)) { return f(21); }')
        self.compare([a,b], ['--export=result'], 'e.result()', 42)

    def test_mutated_inputs_never_panic(self):
        a = self.obj('a', 'int x=42; int result(void) { return x; }')
        data = a.read_bytes()
        bad = self.dir/'mutated.o'
        for offset in range(len(data)):
            mutated = bytearray(data)
            mutated[offset] ^= 0xff
            bad.write_bytes(mutated)
            p = run(BINARY, '--no-entry', '--export=result', bad, '-o', self.dir/'mutated.wasm', ok=False)
            self.assertNotIn('panicked', p.stderr, f'offset {offset}')
            self.assertGreaterEqual(p.returncode, 0, f'crash at offset {offset}')

    def test_truncated_inputs_never_panic(self):
        a = self.obj('a', 'int result(void) { return 42; }')
        data = a.read_bytes()
        bad = self.dir/'bad.o'
        for length in range(len(data)):
            bad.write_bytes(data[:length])
            p = run(BINARY, '--no-entry', '--export=result', bad, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotIn('panicked', p.stderr)
            # Truncation exactly after linking metadata may remove only optional
            # custom sections, leaving a legitimate smaller object.
            if p.returncode == 0:
                self.assertEqual(self.execute(self.dir/'bad.wasm','e.result()'),42)

    def test_conflicting_export_names(self):
        a = self.obj('a', '__attribute__((export_name("same"))) int one(void) { return 1; }')
        b = self.obj('b', '__attribute__((export_name("same"))) int two(void) { return 2; }')
        p = run(BINARY, '--no-entry', a, b, '-o', self.dir/'bad.wasm', ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('conflicting export name', p.stderr)

    def test_unsupported_features_fail_explicitly(self):
        ctor = self.obj('ctor', 'volatile int x; __attribute__((constructor)) void init(void) { x+=42; } int result(void) { return x; }')
        bitcode = self.obj('bitcode', 'int result(void) { return 42; }', '-flto')
        wide = self.obj('wide', 'int result(void) { return 42; }', '--target=wasm64-unknown-unknown')
        cpp = self.dir/'template.cc'
        cpp.write_text('template<typename T> __attribute__((noinline)) T twice(T x) { return x*2; } extern "C" int result(void) { return twice(21); }')
        comdat = self.dir/'template.o'
        run(CLANG, '--target=wasm32-unknown-unknown', '-O1', '-fno-exceptions', '-c', cpp, '-o', comdat)
        for obj, expected in [(ctor, 'constructors require'), (bitcode, 'LLVM bitcode'), (wide, 'wasm32'), (comdat, 'COMDAT')]:
            p = run(BINARY, '--no-entry', '--export=result', obj, '-o', self.dir/'fail.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0, f"expected {expected}: {p.stderr}")
            self.assertIn(expected, p.stderr)

    def test_invalid_options_and_memory(self):
        a = self.obj('a', 'int result(void) { return 42; }')
        for flag in ('--shared', '--initial-memory=1', '--max-memory=0', '--initial-memory=65536'):
            p = run(BINARY, '--no-entry', '--export=result', flag, a, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn('panicked', p.stderr)


if __name__ == '__main__':
    unittest.main()
