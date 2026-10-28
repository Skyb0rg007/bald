#!/usr/bin/env python3
"""Frozen F518: select Wasm IR/native COMDATs before code generation."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

WASM = Path(sys.argv.pop(1)).resolve()

class Cases(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-f518-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, args):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env, capture_output=True, timeout=90)
        self.assertEqual(result.returncode, 0, f'{args}: {result.stderr.decode(errors="replace")}')
        return result

    def obj(self, name, source, thin, native=False):
        path = self.root / (name + '.ll')
        path.write_text('target triple = "wasm32-unknown-unknown"\n$cg = comdat any\n' + source)
        output = path.with_suffix('.o')
        self.tool(['clang-18', '-target', 'wasm32-unknown-unknown', '-O2', '-c', *([] if native else ['-flto=thin' if thin else '-flto']), path, '-o', output])
        return output

    def check_groups(self, weak):
        linkage = 'weak_odr ' if weak else ''
        for thin in [False, True]:
            ir = self.obj('ir', f'define {linkage}i32 @cg() noinline comdat {{ ret i32 1 }}\ndefine i32 @g1() {{ %v = call i32 @cg()\nret i32 %v }}\n', thin)
            native = self.obj('native', f'define {linkage}i32 @cg() noinline comdat {{ ret i32 2 }}\ndeclare i32 @g1()\ndefine i32 @entry() {{ %a = call i32 @g1()\n%b = call i32 @cg()\n%c = mul i32 %a, 10\n%d = add i32 %c, %b\nret i32 %d }}\n', thin, native=True)
            for reverse in [False, True]:
                inputs = [native, ir] if reverse else [ir, native]
                values = []
                for reference in [False, True]:
                    output = self.root / f'out-{reference}.wasm'
                    tool = reference_lld('wasm-ld') if reference else WASM
                    self.tool([tool, '--no-entry', '--export=entry', '--export=cg', '--thinlto-cache-dir=' + str(self.root / 'cache'), *([] if reference else ['--lto-library=/usr/lib/llvm-18/lib/libLTO.so']), *inputs, '-o', output])
                    run = self.tool(['node', '-e', 'const fs=require("fs");WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(x=>console.log(x.instance.exports.entry(),x.instance.exports.cg()));', output])
                    values.append(tuple(map(int, run.stdout.split())))
                self.assertEqual(values[0], values[1])
                self.assertEqual(values[0][1], 2 if reverse else 1)
                if weak:
                    self.assertEqual(values[0][0], 22 if reverse else 11)

    def test_f518_ir_native_comdat_keeps_first_group(self):
        self.check_groups(weak=True)

    def test_f518_strong_comdat_members_are_coalesced(self):
        self.check_groups(weak=False)

if __name__ == '__main__':
    unittest.main()
