#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build the pinned LLVM LTO runtime and Bald's helper for native Windows PE LTO.

This builds LLVM as LLVM-<major>.dll (see llvm_windows_dll.py) with LTO.dll,
then installs the helper beside them. Put the installation's bin first on PATH
so tests and Bald's discovery select this LTO.dll over the compiler's copy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import urllib.request

import llvm_windows_dll
from script_support import load_script

# Match the native LLVM installed by setup-windows.ps1, whose Clang compiles
# the bitcode this runtime consumes.
TAG = 'llvmorg-22.1.8'
REVISION = 'ca7933e47d3a3451d81e72ac174dcb5aa28b59d1'
# The release's source archive, not a codeload snapshot of the tag: GitHub
# generates those on demand, about 100 times slower to download.
SOURCE = 'llvm-project-22.1.8.src'
SOURCE_SHA256 = '922f1817a0df7b1489272d18134ee0087a8b068828f87ac63b9861b1a9965888'
# Wasm LTO tests on Windows load this LTO.dll too, as Bald's discovery does.
TARGETS = 'X86;AArch64;WebAssembly'
# LLVM tools tests run from llvm-config's bindir that the native LLVM
# installer omits. They link against the DLL, so they cost little to build.
TOOLS = ('opt', 'llvm-as', 'llvm-dis', 'llvm-dwarfdump', 'llvm-mc')
ROOT = Path(__file__).resolve().parent.parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--llvm', type=Path, required=True,
                   help='LLVM installation supplying clang-cl, clang++ and lld-link, and compiling test bitcode')
    p.add_argument('--tools', type=Path,
                   help='installation from build-windows-test-llvm.py whose clang and tools, with every target, '
                        'replace the native ones here')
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
    stamp = install/'bald-sdk.json'
    compiler = subprocess.check_output([str(llvm_bin/'clang-cl.exe'), '--version'], text=True).splitlines()[0]
    # This LLVM reads bitcode from its own or older Clang releases only.
    major = int(compiler.split('version ', 1)[1].split('.')[0])
    if major > int(TAG.removeprefix('llvmorg-').split('.')[0]):
        p.error(f'{compiler} is newer than {TAG}; update the pinned source')
    identity = {'tag': TAG, 'revision': REVISION, 'source_sha256': SOURCE_SHA256,
                'machine': platform.machine(), 'compiler': compiler,
                'recipe_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    if not stamp.exists() or json.loads(stamp.read_text()) != identity:
        # setup-windows.ps1 reruns in place; rebuild rather than mix recipes.
        for stale in (install, d/'build'):
            shutil.rmtree(stale, ignore_errors=True)
        build_llvm(d, install, llvm_bin, a.jobs)
        stamp.write_text(json.dumps(identity, indent=2)+'\n')
    llvm_config = install/'bin/llvm-config.exe'
    if subprocess.check_output([str(llvm_config), '--shared-mode', 'lto', 'all-targets'], text=True).strip() != 'shared':
        raise RuntimeError('LLVM DLL does not contain the LTO and target components')
    # Tests take their toolchain from llvm-config's bindir, as with a full
    # LLVM installation: the native installer's, beside the TOOLS built here.
    # The installer omits llvm-readelf; llvm-readobj under that name acts as
    # readelf. It is linked, not built: the DLL lacks its Option library.
    links = [(llvm_bin/f'{tool}.exe', name) for tool, name in (
        ('clang', 'clang'), ('clang++', 'clang++'), ('lld-link', 'lld-link'), ('llvm-ar', 'llvm-ar'),
        ('llvm-objdump', 'llvm-objdump'), ('llvm-readobj', 'llvm-readobj'), ('llvm-readobj', 'llvm-readelf'))]
    if a.tools:
        # The full test toolchain is the same LLVM release, so its clang's
        # bitcode suits this LTO.dll; take every tool it has over the above.
        tools = a.tools.resolve()
        built = {path.stem: path for path in (tools/'bin').glob('*.exe')}
        links = [(built.get(name, source), name) for source, name in links]
        links += [(path, name) for name, path in built.items() if name not in {name for _, name in links}]
        # Clang finds its headers beside its own bin, wherever it is linked.
        resources = install/'lib'/'clang'
        shutil.rmtree(resources, ignore_errors=True)
        shutil.copytree(tools/'lib'/'clang', resources)
    for source, name in links:
        target = install/'bin'/f'{name}.exe'
        target.unlink(missing_ok=True)
        try:
            os.link(source, target)
        except OSError:
            shutil.copy2(source, target)
    # The helper follows the checkout, so rebuild it even over a cached runtime.
    subprocess.run(['cargo', 'run', '--quiet', '--locked', '--manifest-path', str(ROOT/'Cargo.toml'),
                    '-p', 'bald-lto-build', '--', '--llvm-config', str(llvm_config),
                    '--cxx', str(llvm_bin/'clang++.exe'), '--install-dir', str(install/'bin')], check=True)
    # Bald accepts the helper only when it shares LTO.dll's loaded runtime.
    helper = install/'bin'/f"bald-lto-{TAG.removeprefix('llvmorg-').split('.')[0]}.dll"
    check = '''import ctypes,sys
lto=ctypes.CDLL(sys.argv[1]); helper=ctypes.CDLL(sys.argv[2])
lto.lto_get_version.restype=helper.bald_lto_runtime_identity.restype=ctypes.c_void_p
assert lto.lto_get_version()==helper.bald_lto_runtime_identity(), 'helper and LTO.dll load different LLVM runtimes'
'''
    subprocess.run([sys.executable, '-c', check, str(install/'bin/LTO.dll'), str(helper)], check=True)
    print(f'{install/"bin"}: PE LTO runtime and helper')


def fetch_source(d, projects=()):
    """The pinned LLVM source tree in `d`, with `projects` beside llvm,
    downloaded and checked once."""
    archive = d/f'{SOURCE}.tar.xz'
    if not archive.exists():
        temporary = d/'source.download'
        urllib.request.urlretrieve(
            f'https://github.com/llvm/llvm-project/releases/download/{TAG}/{SOURCE}.tar.xz', temporary)
        temporary.rename(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise RuntimeError('LLVM source checksum mismatch')
    source = d/'source'
    # Unbuilt documentation and tests hold paths beyond Windows' MAX_PATH.
    load_script('build-wasm-llvm-sdk.py').extract_source(
        archive, source, SOURCE.removeprefix('llvm-project-'),
        exclude=('llvm/docs/', 'llvm/test/', 'llvm/unittests/',
                 *(f'{project}/{part}/' for project in projects for part in ('docs', 'test', 'unittests'))),
        projects=projects)
    return source


def build_llvm(d, install, llvm_bin, jobs):
    source = fetch_source(d)
    build = d/'build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX='+str(install),
                    '-DCMAKE_C_COMPILER='+str(llvm_bin/'clang-cl.exe'),
                    '-DCMAKE_CXX_COMPILER='+str(llvm_bin/'clang-cl.exe'),
                    '-DCMAKE_LINKER='+str(llvm_bin/'lld-link.exe'),
                    '-DLLVM_APPEND_VC_REV=ON', '-DLLVM_FORCE_VC_REVISION='+REVISION,
                    '-DLLVM_TARGETS_TO_BUILD='+TARGETS, *llvm_windows_dll.CMAKE_OPTIONS,
                    '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
                    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_DOCS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF',
                    '-DLLVM_INCLUDE_BENCHMARKS=OFF'], check=True)
    llvm_windows_dll.list_closure(source/'llvm', build, jobs)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(jobs), '--target', 'LLVM', 'LTO', 'llvm-config',
                    *TOOLS], check=True)
    for component in ('LLVM', 'LTO', 'llvm-config', 'llvm-headers', *TOOLS):
        subprocess.run(['cmake', '--install', str(build), '--component', component], check=True)


if __name__ == '__main__':
    main()
