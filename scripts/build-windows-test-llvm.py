#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build clang and the LLVM tools Bald's Windows tests use, for every target.

The native LLVM installer's clang has no PowerPC, SystemZ, LoongArch, Sparc
or Mips backends, its llvm-objcopy no zlib or zstd, and it ships no dsymutil, so
tests that assemble for those targets or compress debug sections cannot run
on Windows. This builds the same pinned LLVM release as the PE LTO SDK,
statically and with zlib and zstd, into `--directory`/install. Pass that installation
to build-pe-llvm-sdk.py `--tools`, which links it into the SDK's bin, the
directory tests take their toolchain from.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import urllib.request

from script_support import load_script

SDK = load_script('build-pe-llvm-sdk.py')
# The backends Bald's tests target: the native installer's, then the rest.
TARGETS = 'X86;AArch64;ARM;BPF;NVPTX;RISCV;WebAssembly;PowerPC;SystemZ;LoongArch;Sparc;Mips'
ZLIB = 'zlib-1.3.1'
ZLIB_URL = f'https://github.com/madler/zlib/releases/download/v1.3.1/{ZLIB}.tar.gz'
ZLIB_SHA256 = '9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23'
ZSTD = 'zstd-1.5.7'
ZSTD_URL = f'https://github.com/facebook/zstd/releases/download/v1.5.7/{ZSTD}.tar.gz'
ZSTD_SHA256 = 'eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3'
# Installed with their CMake components; clang-resource-headers are clang's
# own headers, found beside its bin.
TOOLS = ('clang', 'clang-resource-headers', 'llvm-objcopy', 'dsymutil', 'llvm-mc', 'llvm-objdump',
         'llvm-readobj', 'llvm-dwarfdump', 'llvm-nm', 'llvm-ar', 'opt', 'llvm-as', 'llvm-dis')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--llvm', type=Path, required=True,
                   help='LLVM installation supplying clang-cl and lld-link to build with')
    p.add_argument('--jobs', type=int, default=os.cpu_count())
    a = p.parse_args()
    if os.name != 'nt':
        p.error('build on native Windows after loading windows-env.ps1')
    if a.jobs < 1:
        p.error('--jobs must be positive')
    llvm_bin = a.llvm.resolve()/'bin'
    d = a.directory.resolve()
    d.mkdir(parents=True, exist_ok=True)
    install = d/'install'
    stamp = install/'bald-test-llvm.json'
    compiler = subprocess.check_output([str(llvm_bin/'clang-cl.exe'), '--version'], text=True).splitlines()[0]
    identity = {'tag': SDK.TAG, 'revision': SDK.REVISION, 'source_sha256': SDK.SOURCE_SHA256,
                'zlib_sha256': ZLIB_SHA256, 'zstd_sha256': ZSTD_SHA256, 'targets': TARGETS, 'machine': platform.machine(),
                'compiler': compiler, 'recipe_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    if stamp.exists() and json.loads(stamp.read_text()) == identity:
        print(f'{install/"bin"}: test LLVM is current')
        return
    # Ninja rebuilds what a changed recipe affects; only the installation
    # must not mix old and new tools.
    shutil.rmtree(install, ignore_errors=True)
    compilers = ['-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_C_COMPILER='+str(llvm_bin/'clang-cl.exe'),
                 '-DCMAKE_CXX_COMPILER='+str(llvm_bin/'clang-cl.exe'), '-DCMAKE_LINKER='+str(llvm_bin/'lld-link.exe'),
                 # The static CRT: the tools are copied away from any CRT DLL.
                 '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded', '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW']
    zlib_library, zlib_include = build_zlib(d, compilers, a.jobs)
    zstd_library, zstd_include = build_zstd(d, compilers, a.jobs)
    # An extraction from before clang was requested has no clang tree.
    if (d/'source').exists() and not (d/'source'/'clang').exists():
        shutil.rmtree(d/'source')
    source = SDK.fetch_source(d, projects=('clang',))
    build = d/'build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build), *compilers,
                    '-DCMAKE_INSTALL_PREFIX='+str(install), '-DLLVM_ENABLE_PROJECTS=clang',
                    '-DLLVM_APPEND_VC_REV=ON', '-DLLVM_FORCE_VC_REVISION='+SDK.REVISION,
                    '-DLLVM_TARGETS_TO_BUILD='+TARGETS, '-DLLVM_ENABLE_ZLIB=FORCE_ON',
                    # CMake reads a backslash in these as an escape.
                    '-DZLIB_LIBRARY='+zlib_library.as_posix(), '-DZLIB_INCLUDE_DIR='+zlib_include.as_posix(),
                    '-DLLVM_ENABLE_ZSTD=FORCE_ON', '-DLLVM_USE_STATIC_ZSTD=ON',
                    '-Dzstd_LIBRARY='+zstd_library.as_posix(), '-Dzstd_INCLUDE_DIR='+zstd_include.as_posix(),
                    '-DLLVM_ENABLE_LIBXML2=OFF', '-DLLVM_ENABLE_DIA_SDK=OFF',
                    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_DOCS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF',
                    '-DLLVM_INCLUDE_BENCHMARKS=OFF', '-DCLANG_INCLUDE_TESTS=OFF', '-DCLANG_INCLUDE_DOCS=OFF'],
                   check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(a.jobs), '--target', *TOOLS], check=True)
    for component in TOOLS:
        subprocess.run(['cmake', '--install', str(build), '--component', component], check=True)
    # llvm-readobj and llvm-objcopy act as readelf and strip under those names.
    for tool, name in (('llvm-readobj', 'llvm-readelf'), ('llvm-objcopy', 'llvm-strip')):
        target = install/'bin'/f'{name}.exe'
        if not target.exists():
            shutil.copy2(install/'bin'/f'{tool}.exe', target)
    targets = subprocess.check_output([str(install/'bin'/'llvm-mc.exe'), '--version'], text=True)
    # Registered names, as llvm-mc lists them.
    for triple in ('ppc64le', 'systemz', 'loongarch64', 'sparcv9', 'mips64'):
        if triple not in targets:
            raise RuntimeError(f'test LLVM lacks {triple}')
    stamp.write_text(json.dumps(identity, indent=2)+'\n')
    print(f'{install/"bin"}: test LLVM with {TARGETS}')


def unpack(d, name, url, sha256):
    """A pinned source release, downloaded once and extracted afresh."""
    archive = d/f'{name}.tar.gz'
    if not archive.exists():
        temporary = d/f'{name}.download'
        urllib.request.urlretrieve(url, temporary)
        temporary.rename(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != sha256:
        raise RuntimeError(f'{name} source checksum mismatch')
    source = d/name
    shutil.rmtree(source, ignore_errors=True)
    with tarfile.open(archive) as tar:
        tar.extractall(d, filter='data')
    return source


def build_zstd(d, compilers, jobs):
    """A static zstd for LLVM's compression: (library, include directory)."""
    source = unpack(d, ZSTD, ZSTD_URL, ZSTD_SHA256)
    build = d/'zstd-build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'build'/'cmake'), '-B', str(build), *compilers,
                    '-DZSTD_BUILD_PROGRAMS=OFF', '-DZSTD_BUILD_SHARED=OFF', '-DZSTD_BUILD_TESTS=OFF',
                    '-DZSTD_USE_STATIC_RUNTIME=ON'], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(jobs), '--target', 'libzstd_static'],
                   check=True)
    library = next(build.rglob('zstd_static.lib'))
    return library, source/'lib'


def build_zlib(d, compilers, jobs):
    """A static zlib for LLVM's compression: (library, include directory)."""
    source = unpack(d, ZLIB, ZLIB_URL, ZLIB_SHA256)
    build, prefix = d/'zlib-build', d/'zlib'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source), '-B', str(build), *compilers,
                    '-DCMAKE_INSTALL_PREFIX='+str(prefix)], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(jobs), '--target', 'zlibstatic'], check=True)
    # zconf.h is generated into the build tree beside the static library.
    include = prefix/'include'
    include.mkdir(parents=True, exist_ok=True)
    for header in ('zlib.h',):
        shutil.copy2(source/header, include/header)
    shutil.copy2(build/'zconf.h', include/'zconf.h')
    library = prefix/'lib'/'zlibstatic.lib'
    library.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(build/'zlibstatic.lib', library)
    return library, include


if __name__ == '__main__':
    main()
