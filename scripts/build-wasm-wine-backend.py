#!/usr/bin/env python3
"""Cross-build a Windows LLVM backend for Wine acceptance on a Linux host.

Requires MinGW-w64 POSIX compilers, Wine with an initialized prefix, and matching
native llvm-tblgen tools. Supply the source tree from build-wasm-llvm-sdk.py.
This builds a MinGW test backend; it does not validate the MSVC packaging path.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--host-tools', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--prefix', type=Path, required=True)
    p.add_argument('--jobs', type=int, default=2)
    a = p.parse_args()
    if a.jobs < 1: p.error('--jobs must be positive')
    source, build = a.source.resolve(), a.directory.resolve()
    env = {**os.environ, 'WINEPREFIX': str(a.prefix.resolve()), 'WINEDEBUG': '-all'}
    cc, cxx = 'x86_64-w64-mingw32-gcc-posix', 'x86_64-w64-mingw32-g++-posix'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
        '-DCMAKE_SYSTEM_NAME=Windows', '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_C_COMPILER='+cc,
        '-DCMAKE_CXX_COMPILER='+cxx, '-DLLVM_NATIVE_TOOL_DIR='+str(a.host_tools.resolve()),
        '-DLLVM_TARGETS_TO_BUILD=WebAssembly', '-DLLVM_BUILD_LLVM_DYLIB=OFF', '-DLLVM_LINK_LLVM_DYLIB=OFF',
        '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
        '-DLLVM_ENABLE_LIBEDIT=OFF', '-DLLVM_ENABLE_TERMINFO=OFF', '-DLLVM_INCLUDE_TESTS=OFF',
        '-DLLVM_INCLUDE_EXAMPLES=OFF', '-DLLVM_INCLUDE_BENCHMARKS=OFF',
        '-DCMAKE_SHARED_LINKER_FLAGS=-static', '-DCMAKE_EXE_LINKER_FLAGS=-static'], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(a.jobs), '--target', 'LTO', 'llvm-config'], check=True)
    def config(*args):
        return subprocess.check_output(['wine', str(build/'bin/llvm-config.exe'), *args], env=env, text=True).strip()
    version = config('--version'); major = int(version.split('.')[0])
    libs = [str(build/'lib'/name) for name in config('--libnames', '--link-static', 'lto', 'all-targets').split()]
    system = shlex.split(config('--system-libs', '--link-static', 'lto', 'all-targets'))
    worker = build/'bin'/f'bald-lto-worker-{major}.exe'
    subprocess.run([cxx, str(ROOT/'crates/bald-llvm-lto/worker/main.cpp'), '-I'+str(source/'llvm/include'),
        '-I'+str(build/'include'), '-std=c++17', '-O2', '-DNDEBUG', '-fno-exceptions', '-fno-rtti', '-static',
        '-o', str(worker), *libs, *system], check=True)
    identity = subprocess.check_output(['wine', str(worker), '--version'], env=env, text=True).strip()
    assert identity == f'bald-lto-worker protocol 2 LLVM {version} native-resolutions-v1', identity
    backend = build/'backend'; backend.mkdir(exist_ok=True)
    for path in [worker, build/'bin/libLTO.dll']:
        imports = subprocess.check_output(['llvm-readobj', '--coff-imports', str(path)], text=True)
        names = re.findall(r'^\s*Name: (.+\.dll)\s*$', imports, re.MULTILINE | re.IGNORECASE)
        assert all(not name.lower().startswith('lib') for name in names), names
        shutil.copy2(path, backend/path.name)
    shutil.copy2(source/'llvm/LICENSE.TXT', backend/'LLVM-NOTICES')
    (backend/'backend.json').write_text(json.dumps({'version': 1, 'worker_protocol': 2, 'llvm_major': major,
        'llvm_version': version, 'library': 'libLTO.dll', 'worker': worker.name}, indent=2)+'\n')
    print(f'{backend}: {identity}')


if __name__ == '__main__': main()
