#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""The standalone bald-wasm binary's hand-off to its bald-wasm-lto companion,
which the Rust tests cannot reach because they run `bald`.

Usage: uv run --managed-python --script scripts/test-wasm-lto-companion.py [path/to/bald-wasm]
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
NODE = os.environ.get('NODE', 'node')
for tool in [BINARY, CLANG, NODE]:
    if not shutil.which(tool):
        raise SystemExit(f'Required test tool not found: {tool}')

def is_binary(path):
    # Links of the binary under test, such as an isolated install, are the
    # binary too and take BALD_WASM_ARGS.
    return path == BINARY or (os.path.isabs(path) and os.path.isfile(path) and os.path.samefile(path, BINARY))


def run(*args, ok=True, cwd=None, env=None):
    command = [str(a) for a in args]
    if is_binary(command[0]):
        command[1:1] = shlex.split(os.environ.get('BALD_WASM_ARGS', ''))
    p = subprocess.run(command, capture_output=True, text=True, cwd=cwd,
                       env={**(os.environ if env is None else env), 'LLVM_DISABLE_SYMBOLIZATION':'1'})
    if ok and p.returncode:
        raise AssertionError(f'{args}:\n{p.stdout}\n{p.stderr}')
    return p


class LtoCompanion(unittest.TestCase):
    def setUp(self):
        self.node_flags = []
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-wasm-test-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.link_env = {**os.environ, 'XDG_CACHE_HOME': str(self.dir / 'cache')}

    def obj(self, name, source, *flags, compiler=None):
        c = self.dir / (name + '.c')
        c.write_text(source)
        o = c.with_suffix('.o')
        run(compiler or CLANG, '--target=wasm32-unknown-unknown', '-O1', '-ffunction-sections',
            '-fdata-sections', '-c', c, '-o', o, *flags)
        return o

    def execute(self, path, expression, imports='{}'):
        js = '''const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(bytes)) throw Error('invalid module');
const m = new WebAssembly.Module(bytes);
const e = new WebAssembly.Instance(m, IMPORTS).exports;
console.log(JSON.stringify(EXPRESSION));'''.replace('IMPORTS', imports).replace('EXPRESSION', expression)
        return json.loads(run(NODE, *self.node_flags, '-e', js, path).stdout)

    def test_lto_companion_preserves_expanded_response_arguments(self):
        companion = Path(BINARY).with_name('bald-wasm-lto')
        if sys.platform != 'linux' or not companion.is_file():
            self.skipTest('requires the Linux LTO companion')
        install = self.dir/'toolchain with spaces'
        install.mkdir()
        binary = install/'bald-wasm'
        shutil.copy2(BINARY, binary)
        obj = self.obj('handoff', 'int result(void){return 42;}', '-flto=thin')
        # Enough real input bytes to amortize the optional host startup.
        padding = self.obj('handoff_padding', 'const char padding[300000] = {1};')
        output = self.dir/'handoff.wasm'
        response = self.dir/'large response.rsp'
        # Larger than Linux's total exec argument limit. Delete the response
        # before entering the real companion to catch accidental re-expansion.
        arguments = [*shlex.split(os.environ.get('BALD_WASM_ARGS', '')),
                     '--no-entry', '--export=result',
                     *(f'--export-if-defined=unused_{i}' for i in range(100_000)),
                     str(obj), str(padding), '-o', str(output)]
        response.write_text('\n'.join(map(shlex.quote, arguments)))
        proxy = install/'bald-wasm-lto'
        proxy.write_text('#!/bin/sh\nset -e\n/bin/rm -- '+shlex.quote(str(response))+
                         '\nexec '+shlex.quote(str(companion))+' "$@"\n')
        proxy.chmod(0o755)
        run(binary, '@'+str(response), env=self.link_env)
        self.assertFalse(response.exists())
        self.assertEqual(self.execute(output, 'e.result()'), 42)

    def test_small_lto_keeps_optional_host_unstarted(self):
        companion = Path(BINARY).resolve().with_name('bald-wasm-lto')
        if sys.platform != 'linux' or not companion.is_file():
            self.skipTest('Linux optional companion')
        install = self.dir/'tiny toolchain'
        install.mkdir()
        binary = install/'bald-wasm'
        shutil.copy2(BINARY, binary)
        proxy = install/'bald-wasm-lto'
        proxy.write_text('#!/bin/sh\nexit 99\n')
        proxy.chmod(0o755)
        for mode in ('full', 'thin'):
            obj = self.obj('tiny_'+mode, 'int result(void){return 42;}', '-flto='+mode)
            out = self.dir/(mode+'.wasm')
            run(binary, *shlex.split(os.environ.get('BALD_WASM_ARGS', '')),
                '--no-entry', '--export=result', obj, '-o', out, env=self.link_env)
            self.assertEqual(self.execute(out, 'e.result()'), 42)


if __name__ == '__main__':
    unittest.main()
