#!/usr/bin/env python3
"""Build the pinned LLVM LTO runtime and Bald's helper for native Windows PE LTO.

A release LTO.dll links LLVM statically, so no separately built helper can
share its runtime. This builds LLVM as LLVM-<major>.dll with LTO.dll, then
installs the helper beside them. Put the installation's bin first on PATH so
tests and Bald's discovery select this LTO.dll over the compiler's copy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import urllib.request

from script_support import load_script

# Match the native LLVM installed by setup-windows.ps1, whose Clang compiles
# the bitcode this runtime consumes.
TAG = 'llvmorg-22.1.8'
REVISION = 'ca7933e47d3a3451d81e72ac174dcb5aa28b59d1'
SOURCE_SHA256 = '9dd0aba32a0c2b9e8e808e9b67502cc977f22220f67268bbfd937fa07e5ee6ce'
TARGETS = 'X86;AArch64'
# LLVM-<major>.dll whole-archives only listed components; a dependency outside
# the list contributes just the objects something else references, dropping
# exports the helper needs. So list the whole `llvm-config --link-static
# --libnames lto all-targets` closure for this tag and TARGETS, which the build
# verifies. The default "all" is unusable: ORC's annotations fail as a DLL.
COMPONENTS = '''AArch64Disassembler AArch64AsmParser AArch64CodeGen AArch64Desc AArch64Utils
AArch64Info X86TargetMCA MCA X86Disassembler X86AsmParser X86CodeGen X86Desc X86Info MCDisassembler
AsmPrinter LTO Plugins Passes IRPrinter HipStdPar Coroutines GlobalISel SelectionDAG CFGuard ipo
Instrumentation Vectorize SandboxIR Linker FrontendOpenMP FrontendDirective FrontendAtomic
FrontendOffloading ObjectYAML Extensions CodeGen Target ScalarOpts InstCombine ObjCARCOpts CodeGenTypes
CGData BitWriter AggressiveInstCombine TransformUtils Analysis ProfileData Symbolize DebugInfoBTF
DebugInfoPDB DebugInfoMSF DebugInfoCodeView DebugInfoGSYM DebugInfoDWARF Object TextAPI MCParser
IRReader AsmParser MC DebugInfoDWARFLowLevel BitReader FrontendHLSL Core Remarks BitstreamReader
BinaryFormat TargetParser Support Demangle'''.split()
ROOT = Path(__file__).resolve().parent.parent


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--llvm', type=Path, required=True,
                   help='LLVM installation supplying clang-cl, clang++ and lld-link, and compiling test bitcode')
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
        if stamp.exists():
            raise RuntimeError('SDK identity differs; use a new directory')
        build_llvm(d, install, llvm_bin, a.jobs)
        stamp.write_text(json.dumps(identity, indent=2)+'\n')
    llvm_config = install/'bin/llvm-config.exe'
    if subprocess.check_output([str(llvm_config), '--shared-mode', 'lto', 'all-targets'], text=True).strip() != 'shared':
        raise RuntimeError('LLVM DLL does not contain the LTO and target components')
    # The helper follows the checkout, so rebuild it even over a cached runtime.
    subprocess.run([sys.executable, str(ROOT/'scripts/build-lto-adapter.py'), '--llvm-config', str(llvm_config),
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


def build_llvm(d, install, llvm_bin, jobs):
    archive = d/'source.tar.gz'
    if not archive.exists():
        temporary = d/'source.download'
        urllib.request.urlretrieve(f'https://codeload.github.com/llvm/llvm-project/tar.gz/{REVISION}', temporary)
        temporary.rename(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise RuntimeError('LLVM source checksum mismatch')
    source = d/'source'
    # Unbuilt documentation and tests hold paths beyond Windows' MAX_PATH.
    load_script('build-wasm-llvm-sdk.py').extract_source(
        archive, source, REVISION, exclude=('llvm/docs/', 'llvm/test/', 'llvm/unittests/'))
    build = d/'build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX='+str(install),
                    '-DCMAKE_C_COMPILER='+str(llvm_bin/'clang-cl.exe'),
                    '-DCMAKE_CXX_COMPILER='+str(llvm_bin/'clang-cl.exe'),
                    '-DCMAKE_LINKER='+str(llvm_bin/'lld-link.exe'),
                    '-DLLVM_APPEND_VC_REV=ON', '-DLLVM_FORCE_VC_REVISION='+REVISION,
                    '-DLLVM_TARGETS_TO_BUILD='+TARGETS,
                    # MSVC-style hosts need explicit symbol annotations.
                    '-DLLVM_BUILD_LLVM_DYLIB_VIS=ON', '-DLLVM_BUILD_LLVM_DYLIB=ON', '-DLLVM_LINK_LLVM_DYLIB=ON',
                    '-DLLVM_DYLIB_COMPONENTS='+';'.join(COMPONENTS), '-DLLVM_ENABLE_DIA_SDK=OFF',
                    '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
                    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_DOCS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF',
                    '-DLLVM_INCLUDE_BENCHMARKS=OFF'], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(jobs), '--target', 'LLVM', 'LTO', 'llvm-config'], check=True)
    closure = subprocess.check_output([str(build/'bin/llvm-config.exe'), '--link-static', '--libnames', 'lto', 'all-targets'], text=True).split()
    if sorted(n.removeprefix('LLVM').removesuffix('.lib') for n in closure) != sorted(COMPONENTS):
        raise RuntimeError(f'update COMPONENTS to the LLVM closure: {closure}')
    for component in ('LLVM', 'LTO', 'llvm-config', 'llvm-headers'):
        subprocess.run(['cmake', '--install', str(build), '--component', component], check=True)


if __name__ == '__main__':
    main()
