#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Cross-build a Windows LLVM backend for Wine acceptance on a Linux host.

Requires MinGW-w64 POSIX compilers, Wine with an initialized prefix, and matching
native llvm-tblgen tools. Supply the source tree from build-wasm-llvm-sdk.py.
This builds a MinGW test backend; it does not validate the MSVC packaging path.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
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
    build.mkdir(parents=True, exist_ok=True)
    # Static Windows LLVM archives cannot share globals across two DLLs. Add
    # the bridge to libLTO itself, so compiler and metadata use one runtime.
    inject = build/'bald-helper.cmake'
    sources = [str(ROOT/'crates/bald-llvm-lto-adapter-sources/src'/name) for name in ['main.cpp', 'metadata.cpp']]
    inject.write_text('function(bald_attach)\n  target_sources(LTO PRIVATE '+
                      ' '.join('"'+s+'"' for s in sources)+')\nendfunction()\n'+
                      'cmake_language(DEFER CALL bald_attach)\n')
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
        '-DCMAKE_PROJECT_INCLUDE='+str(inject), '-DCMAKE_SYSTEM_NAME=Windows', '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_C_COMPILER='+cc,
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
    backend = build/'backend'; backend.mkdir(exist_ok=True)
    library = build/'bin/libLTO.dll'
    shutil.copy2(library, backend/library.name)
    shutil.copy2(source/'llvm/LICENSE.TXT', backend/'LLVM-NOTICES')
    (backend/'backend.json').write_text(json.dumps({'llvm_major': major,
        'llvm_version': version, 'library': library.name, 'helper': library.name,
        'helper_sha256': hashlib.sha256((backend/library.name).read_bytes()).hexdigest()}, indent=2)+'\n')
    print(f'{backend}: LLVM {version} combined libLTO/helper')



if __name__ == '__main__': main()
