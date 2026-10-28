#!/usr/bin/env python3
"""F513: Wasm lazy IR runtime providers join the link before optimization."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class Runtime(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-wasm-runtime-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                              capture_output=True, timeout=90)

    def checked(self, args):
        result = self.run_tool(args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def ir(self, name, source, thin=False, native=False):
        path = self.root / (name + '.ll')
        path.write_text('target triple = "wasm32-unknown-unknown"\n' + source)
        output = path.with_suffix('.o')
        self.checked(['clang-18', '-target', 'wasm32-unknown-unknown', '-O0', '-c',
                      *([] if native else ['-flto=thin' if thin else '-flto']), path, '-o', output])
        return output

    def link(self, inputs, reference, flags=()):
        output = self.root / ('ref.wasm' if reference else 'out.wasm')
        tool = reference_lld('wasm-ld') if reference else BINARY
        return self.run_tool([tool, '--no-entry', '--export=entry', '--trace',
                              *([] if reference else ['--lto-library=/usr/lib/llvm-18/lib/libLTO.so']),
                              *flags, *inputs, '-o', output]), output

    def test_unused_runtime_ir_is_selected_without_intrinsic_hints_or_budget(self):
        for thin in [False, True]:
            eager = self.ir('entry', 'define i32 @entry() { ret i32 42 }\ndefine i32 @marker() { ret i32 1 }\ndeclare double @llvm.sqrt.f64(double)\ndefine double @unused_sqrt(double %x) { %v = call double @llvm.sqrt.f64(double %x)\nret double %v }\n', thin)
            # A native or unrelated IR provider must stay lazy, while a runtime
            # IR provider's second definition exposes its early extraction.
            for name, native in [('memset', False), ('sin', False), ('unrelated', False), ('memset', True)]:
                runtime = name != 'unrelated'
                provider = self.ir('provider', (f'define double @{name}(double %x) {{ ret double %x }}\n' if name == 'sin' else f'define ptr @{name}(ptr %p, i32 %c, i32 %n) {{ ret ptr %p }}\n') + 'define i32 @marker() { ret i32 2 }\n', thin, native)
                archive = self.root / 'provider.a'
                if archive.exists(): archive.unlink()
                self.checked(['llvm-ar', 'rcs', archive, provider])
                for reference in [True, False]:
                    result, output = self.link([eager, archive], reference)
                    if runtime and not native:
                        self.assertNotEqual(result.returncode, 0, (thin, name, native, reference, result.stdout))
                        self.assertIn(b'marker', result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertNotIn(b'provider.a(', result.stdout)
                        run = self.checked(['node', '-e', 'WebAssembly.instantiate(require("fs").readFileSync(process.argv[1]),{}).then(x=>console.log(x.instance.exports.entry()))', output])
                        self.assertEqual(run.strip(), b'42')

    def test_large_provider_is_not_dropped_by_a_speculation_budget(self):
        eager = self.ir('entry', 'define i32 @entry() { ret i32 42 }\ndefine i32 @marker() { ret i32 1 }\n')
        import random
        payload = ''.join('\\' + format(x, '02x') for x in random.Random(513).randbytes(131072))
        provider = self.ir('large', 'define ptr @memset(ptr %p, i32 %c, i32 %n) { ret ptr %p }\ndefine i32 @marker() { ret i32 2 }\n@payload = constant [131072 x i8] c"' + payload + '"\n')
        self.assertGreater(provider.stat().st_size, 65536)
        archive = self.root / 'large.a'
        self.checked(['llvm-ar', 'rcs', archive, provider])
        for reference in [True, False]:
            result, _ = self.link([eager, archive], reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'marker', result.stderr)

    def test_native_only_link_does_not_start_speculative_lto(self):
        eager = self.ir('native', 'define i32 @entry() { ret i32 42 }\ndefine i32 @marker() { ret i32 1 }\n', native=True)
        provider = self.ir('provider', 'define ptr @memset(ptr %p, i32 %c, i32 %n) { ret ptr %p }\ndefine i32 @marker() { ret i32 2 }\n')
        archive = self.root / 'provider.a'
        self.checked(['llvm-ar', 'rcs', archive, provider])
        for reference in [True, False]:
            result, _ = self.link([eager, archive], reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b'provider.a(', result.stdout)

    def test_actual_codegen_memory_call_uses_the_bitcode_provider(self):
        for thin in [False, True]:
            eager = self.ir('clear', 'declare void @llvm.memset.p0.i32(ptr, i8, i32, i1)\ndefine void @clear(ptr %p, i32 %n) #0 { call void @llvm.memset.p0.i32(ptr %p, i8 0, i32 %n, i1 false)\nret void }\ndefine i32 @entry() { ret i32 42 }\nattributes #0 = { noinline "target-features"="-bulk-memory" }\n', thin)
            source = self.root / 'memset.c'
            source.write_text('void *memset(void *d,int c,unsigned n){volatile unsigned char *p=d;while(n--)*p++=(unsigned char)c;return d;}')
            provider = self.root / 'memset.o'
            self.checked(['clang-18', '-target', 'wasm32-unknown-unknown', '-O2', '-fno-builtin', '-flto=thin' if thin else '-flto', '-c', source, '-o', provider])
            archive = self.root / 'memset.a'
            if archive.exists(): archive.unlink()
            self.checked(['llvm-ar', 'rcs', archive, provider])
            for reference in [True, False]:
                result, output = self.link([eager, archive], reference, ['--export=clear', '--export-memory'])
                self.assertEqual(result.returncode, 0, result.stderr)
                if reference:
                    self.assertIn(b'memset.a(', result.stdout)
                run = self.checked(['node', '-e', 'WebAssembly.instantiate(require("fs").readFileSync(process.argv[1]),{}).then(x=>{const m=new Uint8Array(x.instance.exports.memory.buffer);m.fill(255,4096,4396);x.instance.exports.clear(4096,300);if(m.slice(4096,4396).some(v=>v))process.exit(1);console.log(x.instance.exports.entry());})', output])
                self.assertEqual(run.strip(), b'42')

    def test_foreign_runtime_abi_stays_lazy(self):
        eager = self.ir('entry', 'define i32 @entry() { ret i32 42 }\ndefine i32 @marker() { ret i32 1 }\n')
        provider = self.ir('arm', 'define void @__aeabi_memset(ptr %p, i32 %n, i32 %c) { ret void }\ndefine i32 @marker() { ret i32 2 }\n')
        archive = self.root / 'arm.a'
        self.checked(['llvm-ar', 'rcs', archive, provider])
        for reference in [True, False]:
            result, _ = self.link([eager, archive], reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b'arm.a(', result.stdout)

if __name__ == '__main__':
    unittest.main()
