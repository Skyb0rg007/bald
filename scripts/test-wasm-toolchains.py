#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Real C libc and Rust acceptance links; all requested checks are mandatory.

Requires clang, Node, and Rust's wasm32-wasip1/wasm32-unknown-unknown targets.
Pass a WASI sysroot and optionally its Clang runtime resource directory.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--linker', required=True, type=Path)
p.add_argument('--partial', action='store_true', help='insert a relocatable link before the final link')
p.add_argument('--sysroot', required=True, type=Path)
p.add_argument('--resource-dir', type=Path)
p.add_argument('--wasmtime', type=Path, help='also validate every output with this Wasmtime executable')
a = p.parse_args()
linker = a.linker.resolve()
if a.partial:
    os.environ['BALD_REAL_LINKER'] = str(linker)
    linker = Path(__file__).with_name('wasm-partial-driver.py').resolve()
clang = os.environ.get('CLANG', 'clang')
node = os.environ.get('NODE', 'node')
rustc = os.environ.get('RUSTC', 'rustc')

def run(*args):
    result = subprocess.run([str(x) for x in args], text=True, capture_output=True)
    if result.returncode:
        raise SystemExit(f'Command failed: {args}\n{result.stdout}\n{result.stderr}')
    return result.stdout

with tempfile.TemporaryDirectory(prefix='bald-wasm-toolchains-') as tmp:
    d = Path(tmp)
    wasi = d/'wasi.js'
    wasi.write_text('''const fs=require('fs'); const {WASI}=require('wasi');
const wasi=new WASI({version:'preview1',args:[],env:{},returnOnExit:true});
const m=new WebAssembly.Module(fs.readFileSync(process.argv[2]));
process.exitCode=wasi.start(new WebAssembly.Instance(m,{wasi_snapshot_preview1:wasi.wasiImport}));
''')
    c = d/'hello.c'
    c.write_text('''#include <stdio.h>
#include <stdlib.h>
int main(void) {
  int *p=malloc(4096*sizeof(int)); if (!p) return 1;
  for(int i=0;i<4096;i++) p[i]=i;
  printf("answer=%d\\n",p[21]*2); free(p); return 0;
}
''')
    flags = []
    if a.resource_dir:
        flags = [f'-resource-dir={a.resource_dir}', '-isystem',
                 str(Path(run(clang, '--print-resource-dir').strip())/'include')]
    out = d/'c.wasm'
    run(clang, '--target=wasm32-wasi', f'--sysroot={a.sysroot}', *flags,
        f'-fuse-ld={linker}', c, '-o', out)
    assert run(node, wasi, out).strip() == 'answer=42'
    if a.wasmtime:
        assert run(a.wasmtime, 'run', out).strip() == 'answer=42'
        print('PASS: Wasmtime C WASI')
    print('PASS: C WASI libc, malloc/free and printf')
    rs = d/'hello.rs'
    rs.write_text('fn main() { let v:Vec<i32>=(1..=6).collect(); println!("answer={}",v.iter().sum::<i32>()*2); }')
    out = d/'rust.wasm'
    run(rustc, '--target', 'wasm32-wasip1', '-C', 'opt-level=1', '-C', f'linker={linker}', rs, '-o', out)
    assert run(node, wasi, out).strip() == 'answer=42'
    if a.wasmtime:
        assert run(a.wasmtime, 'run', out).strip() == 'answer=42'
        print('PASS: Wasmtime Rust WASI')
    print('PASS: Rust WASI standard library, allocator and stdout')
    rs.write_text('#[no_mangle] pub extern "C" fn answer(n:i32)->i32 { let v:Vec<i32>=(1..=n).collect(); v.iter().sum::<i32>()*2 }')
    out = d/'core.wasm'
    run(rustc, '--target', 'wasm32-unknown-unknown', '--crate-type', 'cdylib', '-C', 'opt-level=1', '-C', f'linker={linker}', rs, '-o', out)
    result = run(node, '-e', '''const fs=require('fs');
const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports;
console.log(e.answer(6));''', out)
    assert result.strip() == '42'
    if a.wasmtime:
        assert run(a.wasmtime, 'run', '--invoke', 'answer', out, '6').strip() == '42'
        print('PASS: Wasmtime Rust core')
    print('PASS: Rust core WebAssembly library and allocator')
