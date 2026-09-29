"""Build LLVM as one Windows DLL exporting everything Bald's LTO helper uses.

A release LTO.dll links LLVM statically, so no separately built helper can
share its runtime. MSVC-style hosts export only annotated symbols, and
LLVM-<major>.dll whole-archives only its listed components: a dependency
outside the list contributes just the objects something else references,
dropping exports the helper needs. The default "all" list does not compile
(ORC's annotations), so the DLL lists exactly the helper's closure.
"""
from pathlib import Path
import subprocess

# Enough for the DLL's first link to build every library in that closure.
SEED = ['LTO', 'AllTargetsAsmParsers', 'AllTargetsCodeGens', 'AllTargetsDescs',
        'AllTargetsDisassemblers', 'AllTargetsInfos', 'AllTargetsMCAs']
# The closure includes DebugInfoPDB, whose DIA support needs ATL headers.
CMAKE_OPTIONS = ['-DLLVM_BUILD_LLVM_DYLIB_VIS=ON', '-DLLVM_BUILD_LLVM_DYLIB=ON',
                 '-DLLVM_LINK_LLVM_DYLIB=ON', '-DLLVM_DYLIB_COMPONENTS='+';'.join(SEED),
                 '-DLLVM_ENABLE_DIA_SDK=OFF']


def list_closure(source: Path, build: Path, jobs: int) -> None:
    """After configuring with CMAKE_OPTIONS, relist the DLL's components as the
    `lto all-targets` closure. Every component library defines LLVM_EXPORTS
    either way, so the change relinks the DLL without recompiling."""
    # CMake's first run spells build.ninja paths differently from every later
    # run, which ninja takes as a changed command for every object. Settle the
    # files before building, or the relisting recompiles all of LLVM.
    subprocess.run(['cmake', '-S', str(source), '-B', str(build)], check=True)
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(jobs), '--target', 'LLVM', 'llvm-config'],
                   check=True)
    names = subprocess.check_output([str(build/'bin/llvm-config.exe'), '--link-static', '--libnames',
                                     'lto', 'all-targets'], text=True).split()
    components = [name.removeprefix('LLVM').removesuffix('.lib') for name in names]
    subprocess.run(['cmake', '-S', str(source), '-B', str(build),
                    '-DLLVM_DYLIB_COMPONENTS='+';'.join(components)], check=True)
