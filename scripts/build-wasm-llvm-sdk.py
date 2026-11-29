#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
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

import llvm_windows_dll

REVISION = '1cc84bcc08f723a6ba9d845c3fed1777547f45f9'
SOURCE_SHA256 = 'ef47b1de67e897fc838d9610dc803da5d123edb14ffe5dbb691154f2ba9ac40a'
GUID_REUSE_PATCH = Path(__file__).with_name('llvm-thinlto-guid-reuse.patch')

TOOLCHAINS = {
    'emscripten-4.0.14': (REVISION, SOURCE_SHA256),
    'wasi-sdk-33': ('4434dabb69916856b824f68a64b029c67175e532',
                    '8d1c513efc817c7b4bef634156e6666e19462de2044c64e8f2df4fdd375a0600'),
}

def extract_source(archive, source, revision=REVISION, patch=None, exclude=(), projects=()):
    """Extract only build dependencies, without publishing an incomplete tree."""
    source = Path(source)
    patch_key = hashlib.sha256(patch.read_bytes()).hexdigest() if patch else None
    if source.exists():
        marker = source/'.bald-source-patch'
        previous = marker.read_text().strip() if marker.exists() else None
        if previous != patch_key:
            raise RuntimeError('LLVM source patch differs; use a new directory')
        return
    # The monorepo includes intentionally external Clang test symlinks.
    # Build only LLVM, its shared CMake/third-party dependencies and any
    # requested `projects`; keep
    # tarfile's safe extraction checks for every selected member. Publish
    # atomically so an interrupted extraction cannot look like a ready tree.
    with tempfile.TemporaryDirectory(prefix='.llvm-source-', dir=source.parent) as temporary:
        with tarfile.open(archive) as tar:
            members = (member for member in tar if len(member.name.split('/')) > 1
                       and member.name.split('/')[1] in ('llvm', 'cmake', 'third-party', *projects)
                       and not member.name.split('/', 1)[1].startswith(exclude))
            tar.extractall(temporary, members=members, filter='data')
        extracted = Path(temporary, 'llvm-project-'+revision)
        if patch:
            # Do not let an enclosing checkout reinterpret the patch's paths
            # relative to that repository (or silently ignore this subtree).
            git_env = dict(os.environ)
            for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE'):
                git_env.pop(key, None)
            git_env['GIT_CEILING_DIRECTORIES'] = str(extracted.parent.resolve())
            subprocess.run(['git', 'apply', '--check', str(patch.resolve())], cwd=extracted, env=git_env, check=True)
            subprocess.run(['git', 'apply', str(patch.resolve())], cwd=extracted, env=git_env, check=True)
            (extracted/'.bald-source-patch').write_text(patch_key+'\n')
        extracted.rename(source)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--toolchain', choices=TOOLCHAINS, default='emscripten-4.0.14')
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--jobs', type=int, default=2)
    p.add_argument('--cc', default='clang')
    p.add_argument('--cxx', default='clang++')
    p.add_argument('--host-lto', choices=['off', 'thin'], default='off',
                   help='optimize LLVM itself with ThinLTO; does not change application LTO options')
    p.add_argument('--linker', help='host linker identifier or absolute path passed to LLVM_USE_LINKER (for example /usr/bin/ld.lld-18)')
    profile = p.add_mutually_exclusive_group()
    profile.add_argument('--instrument', action='store_true', help='build LLVM with IR PGO instrumentation for training')
    profile.add_argument('--pgo-profile', type=Path, help='build LLVM using a merged profile from the same sources/compiler')
    a = p.parse_args()
    patch = GUID_REUSE_PATCH if a.toolchain == 'emscripten-4.0.14' else None
    revision, source_sha256 = TOOLCHAINS[a.toolchain]
    # WASI's suffix is part of LLVM's serialized symbol-table producer identity,
    # not just branding. Omitting it forces LLVM to rebuild otherwise current
    # IR symbol tables on every link. Leave Emscripten's source default (git).
    version_suffix = '-wasi-sdk' if a.toolchain == 'wasi-sdk-33' else None
    if a.jobs < 1: p.error('--jobs must be positive')
    profile_sha256 = None
    if a.pgo_profile:
        a.pgo_profile = a.pgo_profile.resolve()
        if not a.pgo_profile.is_file() or not a.pgo_profile.stat().st_size:
            p.error('--pgo-profile must name a nonempty merged LLVM profile')
        profile_sha256 = hashlib.sha256(a.pgo_profile.read_bytes()).hexdigest()
    d = a.directory.resolve(); d.mkdir(parents=True, exist_ok=True)
    install = d/'install'; stamp = install/'bald-sdk.json'
    windows = os.name == 'nt'
    suffix = '.exe' if windows else ''
    machine = platform.machine()
    windows_arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(machine.lower(), machine.lower())
    recipe_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    identity = {'revision': revision, 'source_sha256': source_sha256,
                'host': platform.system(), 'machine': machine, 'recipe_sha256': recipe_sha256,
                'version_suffix': version_suffix,
                'host_lto': a.host_lto, 'linker': a.linker, 'instrumented': a.instrument,
                'profile_sha256': profile_sha256, 'cc': a.cc, 'cxx': a.cxx}
    if patch:
        identity['source_patch_sha256'] = hashlib.sha256(patch.read_bytes()).hexdigest()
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
    # Unbuilt documentation and tests hold paths beyond Windows' MAX_PATH.
    extract_source(archive, source, revision, patch,
                   exclude=('llvm/docs/', 'llvm/test/', 'llvm/unittests/') if windows else ())
    build = d/'build'
    subprocess.run(['cmake', '-G', 'Ninja', '-S', str(source/'llvm'), '-B', str(build),
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_INSTALL_PREFIX='+str(install),
                    '-DCMAKE_C_COMPILER='+a.cc, '-DCMAKE_CXX_COMPILER='+a.cxx,
                    '-DLLVM_ENABLE_LTO='+('Thin' if a.host_lto == 'thin' else 'OFF'),
                    '-DLLVM_BUILD_INSTRUMENTED='+('IR' if a.instrument else 'OFF'),
                    '-DLLVM_PROFDATA_FILE='+(str(a.pgo_profile) if a.pgo_profile else ''),
                    '-DLLVM_USE_LINKER='+(a.linker or ''),
                    # Tarballs lack .git. Keep LLVM's internal bitcode producer
                    # identity equal to the compiler built from this revision;
                    # otherwise it rebuilds every embedded IR symbol table.
                    '-DLLVM_APPEND_VC_REV=ON', '-DLLVM_FORCE_VC_REVISION='+revision,
                    *(['-DLLVM_VERSION_SUFFIX='+version_suffix] if version_suffix is not None else []),
                    *(['-DCMAKE_OSX_DEPLOYMENT_TARGET='+os.environ['MACOSX_DEPLOYMENT_TARGET']] if platform.system()=='Darwin' and 'MACOSX_DEPLOYMENT_TARGET' in os.environ else []),
                    '-DLLVM_TARGETS_TO_BUILD=WebAssembly',
                    # llvm-config reports the default target as the host. A
                    # Wasm-only build otherwise leaves it empty, hiding the
                    # MSVC ABI from the helper build.
                    *([f'-DLLVM_DEFAULT_TARGET_TRIPLE={windows_arch}-pc-windows-msvc'] if windows else []),
                    *(llvm_windows_dll.CMAKE_OPTIONS if windows else
                      ['-DLLVM_BUILD_LLVM_DYLIB=ON', '-DLLVM_LINK_LLVM_DYLIB=ON', '-DLLVM_DYLIB_COMPONENTS=LTO;WebAssembly']),
                    '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
                    '-DLLVM_ENABLE_LIBEDIT=OFF', '-DLLVM_ENABLE_TERMINFO=OFF',
                    '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_DOCS=OFF', '-DLLVM_INCLUDE_EXAMPLES=OFF',
                    '-DLLVM_INCLUDE_BENCHMARKS=OFF'], check=True)
    if windows:
        llvm_windows_dll.list_closure(source/'llvm', build, a.jobs)
    # Windows tools link the LLVM DLL, which lacks llvm-readobj's libraries;
    # packaging there uses llvm-readobj from PATH.
    readobj = [] if windows else ['llvm-readobj']
    subprocess.run(['cmake', '--build', str(build), '--parallel', str(a.jobs),
                    '--target', 'LLVM', 'LTO', 'llvm-config', *readobj], check=True)
    for component in ('LLVM', 'LTO', 'llvm-config', *readobj, 'llvm-headers'):
        subprocess.run(['cmake', '--install', str(build), '--component', component], check=True)
    # Copy the exact source notice into the SDK so cached installations are self-contained.
    (install/'LLVM-NOTICES').write_bytes((source/'llvm/LICENSE.TXT').read_bytes())
    if a.pgo_profile and hashlib.sha256(a.pgo_profile.read_bytes()).hexdigest() != profile_sha256:
        raise RuntimeError('PGO profile changed during the build; SDK identity not published')
    if patch and hashlib.sha256(patch.read_bytes()).hexdigest() != identity['source_patch_sha256']:
        raise RuntimeError('LLVM source patch changed during the build; SDK identity not published')
    if hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != recipe_sha256:
        raise RuntimeError('SDK recipe changed during the build; identity not published')
    stamp.write_text(json.dumps(identity, indent=2)+'\n')

if __name__ == '__main__': main()
