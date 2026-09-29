#!/usr/bin/env python3
"""Build the in-process LLVM helper against the selected shared LLVM SDK."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--llvm-config', default='llvm-config')
p.add_argument('--cxx', help='C++ compiler override')
outputs = p.add_mutually_exclusive_group()
outputs.add_argument('--output', help='exact shared-library path')
outputs.add_argument('--install-dir', help='install a versioned helper in this directory')
a = p.parse_args()
root = Path(__file__).resolve().parent.parent

def config(*args):
    return subprocess.check_output([a.llvm_config, *args], text=True).strip()

version = config('--version')
major = int(version.split('.')[0])
prefix, suffix = ('', '.dll') if os.name == 'nt' else ('lib', '.dylib' if sys.platform == 'darwin' else '.so')
name = f'{prefix}bald-lto-{major}{suffix}'
output = (Path(a.install_dir)/name if a.install_dir else Path(a.output or f'target/ci-test/{prefix}bald-lto{suffix}')).resolve()
compiler = a.cxx or str(Path(config('--bindir'))/('clang++.exe' if os.name == 'nt' else 'clang++'))
if config('--shared-mode', 'lto', 'all-targets') != 'shared':
    p.error('the helper must share the LLVM runtime with libLTO; use a shared LLVM SDK')
if os.name == 'nt':
    libdir = Path(config('--libdir'))
    # LLVM's DLL build exports no inline members; link its import library.
    # The driver also requests the static CRT, which MSVC link.exe prefers.
    flags = ['-I'+config('--includedir'), '-D__STDC_CONSTANT_MACROS',
             '-D__STDC_FORMAT_MACROS', '-D__STDC_LIMIT_MACROS', '-fms-runtime-lib=dll',
             '-Xclang', '-fno-dllexport-inlines', '-Xlinker', '/nodefaultlib:libcmt']
    flags.extend(str(libdir/Path(name).with_suffix('.lib')) for name in config('--libnames', 'lto', 'all-targets').split())
    flags.extend(config('--system-libs').split())
else:
    flags = shlex.split(config('--cxxflags', '--ldflags', '--system-libs', '--libs', 'lto', 'all-targets'))
    flags.extend(['-Xlinker', '-rpath', '-Xlinker', config('--libdir')])
    if sys.platform == 'darwin':
        flags.append('-Wl,-headerpad_max_install_names')
shared = ['-shared'] if os.name == 'nt' else ['-dynamiclib' if sys.platform == 'darwin' else '-shared', '-fPIC']
output.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='.bald-lto-build-', dir=output.parent) as directory:
    temporary = Path(directory)/name
    sources = [str(root/'crates/bald-llvm-lto/adapter'/file) for file in ['main.cpp', 'metadata.cpp']]
    subprocess.run([compiler, *sources, *flags, '-std=c++17', '-O2', *shared, '-o', str(temporary)], check=True)
    # Load/version-check in a build-time child so Windows can rename the DLL.
    code = '''import ctypes,os,sys
if os.name == 'nt':
    os.add_dll_directory(sys.argv[3])
library=ctypes.CDLL(sys.argv[1])
library.bald_lto_version.restype=ctypes.c_char_p
assert library.bald_lto_version().decode()==sys.argv[2]
for name in ['bald_lto_runtime_identity', 'bald_lto_run_configured', 'bald_lto_inputs_create', 'bald_lto_inputs_destroy',
             'bald_lto_inputs_inspect', 'bald_lto_inputs_discard', 'bald_lto_skip_index',
             'bald_wasm_metadata_producer', 'bald_wasm_runtime_libcalls', 'bald_wasm_bitcode_symbols',
             'bald_llvm_lookup_intrinsic']:
    getattr(library,name)
address=ctypes.c_void_p.in_dll(library, 'bald_llvm_lookup_intrinsic').value
assert address, 'missing LLVM intrinsic lookup address'
lookup=ctypes.CFUNCTYPE(ctypes.c_uint, ctypes.c_char_p, ctypes.c_size_t)(address)
assert lookup(b'llvm.memcpy', 11) != 0
assert lookup(b'not.an.intrinsic', 15) == 0
'''
    subprocess.run([sys.executable, '-c', code, str(temporary), version, config('--bindir')], check=True)
    os.replace(temporary, output)
print(f'{output}: LLVM {version} shared helper')
