#!/usr/bin/env python3
"""Build a pinned WebAssembly LLVM development runtime, reusable across CI runs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import urllib.request

REVISION = '1cc84bcc08f723a6ba9d845c3fed1777547f45f9'
SOURCE_SHA256 = 'ef47b1de67e897fc838d9610dc803da5d123edb14ffe5dbb691154f2ba9ac40a'

TOOLCHAINS = {
    'emscripten-4.0.14': (REVISION, SOURCE_SHA256),
    'wasi-sdk-33': ('4434dabb69916856b824f68a64b029c67175e532',
                    '8d1c513efc817c7b4bef634156e6666e19462de2044c64e8f2df4fdd375a0600'),
}

def extract_source(archive, source, revision=REVISION):
    """Extract only build dependencies, without publishing an incomplete tree."""
    source = Path(source)
    if source.exists():
        return
    # The monorepo includes intentionally external Clang test symlinks.
    # Build only LLVM and its shared CMake/third-party dependencies; keep
    # tarfile's safe extraction checks for every selected member. Publish
    # atomically so an interrupted extraction cannot look like a ready tree.
    with tempfile.TemporaryDirectory(prefix='.llvm-source-', dir=source.parent) as temporary:
        with tarfile.open(archive) as tar:
            members = (member for member in tar if len(member.name.split('/')) > 1
                       and member.name.split('/')[1] in ('llvm', 'cmake', 'third-party'))
            tar.extractall(temporary, members=members, filter='data')
        Path(temporary, 'llvm-project-'+revision).rename(source)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--toolchain', choices=TOOLCHAINS, default='emscripten-4.0.14')
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--jobs', type=int, default=2)
    p.add_argument('--cc', default='clang')
    p.add_argument('--cxx', default='clang++')
    a = p.parse_args()
    revision, source_sha256 = TOOLCHAINS[a.toolchain]
    if a.jobs < 1: p.error('--jobs must be positive')
    d = a.directory.resolve(); d.mkdir(parents=True, exist_ok=True)
    install = d/'install'; stamp = install/'bald-sdk.json'
    windows = os.name == 'nt'
    suffix = '.exe' if windows else ''
    identity = {'revision': revision, 'source_sha256': source_sha256,
                'host': platform.system(), 'machine': platform.machine(), 'recipe': 4}
    if platform.system() == "Darwin":
        identity["deployment_target"] = os.environ.get("MACOSX_DEPLOYMENT_TARGET")
    if stamp.exists():
        if json.loads(stamp.read_text()) != identity:
            raise RuntimeError('SDK identity differs; use a new directory')
        subprocess.run([str(install/'bin'/('llvm-config'+suffix)), '--version'], check=True)
        return
    archive = d/'source.tar.gz'
    if not archive.exists():
        temporary = d/'source.download'
        urllib.request.urlretrieve(f'https://codeload.github.com/llvm/llvm-project/tar.gz/{revision}', temporary)
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != source_sha256:
            raise RuntimeError('LLVM source checksum mismatch')
        temporary.rename(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != source_sha256:
        raise RuntimeError('LLVM source checksum mismatch')
    source = d/'source'
    if not source.exists():
        extract_source(archive, source, revision)
    build = d/'build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX='+str(install),
                    '-DCMAKE_C_COMPILER='+a.cc, '-DCMAKE_CXX_COMPILER='+a.cxx,
                    # Tarballs lack .git. Keep LLVM's internal bitcode producer
                    # identity equal to the compiler built from this revision;
                    # otherwise it rebuilds every embedded IR symbol table.
                    '-DLLVM_APPEND_VC_REV=ON', '-DLLVM_FORCE_VC_REVISION='+revision,
                    *(['-DCMAKE_OSX_DEPLOYMENT_TARGET='+os.environ['MACOSX_DEPLOYMENT_TARGET']] if platform.system()=='Darwin' and 'MACOSX_DEPLOYMENT_TARGET' in os.environ else []),
                    '-DLLVM_TARGETS_TO_BUILD=WebAssembly', '-DLLVM_BUILD_LLVM_DYLIB='+('OFF' if windows else 'ON'),
                    '-DLLVM_LINK_LLVM_DYLIB='+('OFF' if windows else 'ON'), '-DLLVM_DYLIB_COMPONENTS=LTO;WebAssembly',
                    '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
                    '-DLLVM_ENABLE_LIBEDIT=OFF', '-DLLVM_ENABLE_TERMINFO=OFF',
                    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF', '-DLLVM_INCLUDE_BENCHMARKS=OFF'], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(a.jobs),
                    '--target', *([] if windows else ['LLVM']), 'LTO', 'llvm-config', 'llvm-readobj'], check=True)
    if windows:
        subprocess.run(['cmake', '--build', str(build), '--parallel', str(a.jobs), '--target', 'install-llvm-libraries'], check=True)
    for component in (*([] if windows else ['LLVM']), 'LTO', 'llvm-config', 'llvm-readobj', 'llvm-headers'):
        subprocess.run(['cmake', '--install', str(build), '--component', component], check=True)
    # Copy the exact source notice into the SDK so cached installations are self-contained.
    (install/'LLVM-NOTICES').write_bytes((source/'llvm/LICENSE.TXT').read_bytes())
    stamp.write_text(json.dumps(identity, indent=2)+'\n')

if __name__ == '__main__': main()
