#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Prepare pinned quick-building native Windows application links.

Each recipe builds a public program in minutes and captures one final link,
as prepare-windows-apps.py does for Godot, ripgrep and SQLite. Run via uv in
scripts/windows-env.ps1; bench-windows-apps.py then replays the captures.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

import windows_app_common as common
from script_support import load_script, save_json

RELWITHDEBINFO = ['-DCMAKE_BUILD_TYPE=RelWithDebInfo', '-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded',
                  '-DCMAKE_C_FLAGS_RELWITHDEBINFO=/O2 /Ob2 /DNDEBUG /Z7 /Gy /Gw',
                  '-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=/O2 /Ob2 /DNDEBUG /Z7 /Gy /Gw',
                  '-DCMAKE_EXE_LINKER_FLAGS_RELWITHDEBINFO=/DEBUG:FULL /INCREMENTAL:NO /OPT:REF,ICF',
                  '-DCMAKE_SHARED_LINKER_FLAGS_RELWITHDEBINFO=/DEBUG:FULL /INCREMENTAL:NO /OPT:REF,ICF']
RECIPES = {
    'zstd': {
        'url': 'https://github.com/facebook/zstd.git', 'tag': 'v1.5.7',
        'revision': 'f8745da6ff1ad1e7bab384bd1f9d742439278e99',
        'cmake_source': 'build/cmake', 'target': 'zstd', 'output': 'zstd.exe',
        'cmake_args': ['-DZSTD_BUILD_SHARED=OFF', '-DZSTD_BUILD_TESTS=OFF', '-DZSTD_PROGRAMS_LINK_SHARED=OFF',
                       '-DZSTD_MULTITHREAD_SUPPORT=ON'],
        'source_file': 'programs/zstdcli.c',
    },
    # MSVC cl.exe /Zi objects (compiler type-server PDBs) linked into a DLL.
    'cpython': {
        'url': 'https://github.com/python/cpython.git', 'tag': 'v3.13.18',
        'revision': '0d4bd512fc429e3d4eacdd113c975e161f21644d',
        'output': 'python313.dll', 'source_file': 'Modules/main.c',
    },
    # A DLL with exports (libcurl.dll), run through the curl.exe importing it.
    'curl': {
        'url': 'https://github.com/curl/curl.git', 'tag': 'curl-8_23_0',
        'revision': '3163ec065643ba20709f190111f42c3e1fe95273',
        'cmake_source': '.', 'target': 'curl', 'output': 'libcurl.dll', 'host': 'src/curl.exe',
        'cmake_args': ['-DBUILD_SHARED_LIBS=ON', '-DBUILD_STATIC_LIBS=OFF', '-DBUILD_CURL_EXE=ON',
                       '-DCURL_USE_SCHANNEL=ON', '-DCURL_USE_LIBPSL=OFF', '-DUSE_LIBIDN2=OFF', '-DCURL_ZLIB=OFF',
                       '-DCURL_BROTLI=OFF', '-DCURL_ZSTD=OFF', '-DUSE_NGHTTP2=OFF', '-DCURL_DISABLE_LDAP=ON',
                       '-DBUILD_TESTING=OFF', '-DENABLE_CURL_MANUAL=OFF', '-DBUILD_LIBCURL_DOCS=OFF',
                       '-DBUILD_MISC_DOCS=OFF'],
        'source_file': 'lib/transfer.c',
    },
    # A large Rust binary: uv's profiling profile is release with full debug
    # information and no LTO. Cargo's default 16 codegen units replace its 1.
    'uv': {
        'url': 'https://github.com/astral-sh/uv.git', 'tag': '0.13.13',
        'revision': 'f213d1e48907decaf429002021f5f8a0c282c074',
        'cargo': ['build', '--locked', '--profile', 'profiling', '--bin', 'uv'], 'output': 'uv.exe',
        'cargo_env': {'CARGO_PROFILE_PROFILING_CODEGEN_UNITS': '16', 'CARGO_INCREMENTAL': '0',
                      'RUSTFLAGS': '-C link-arg=/DEBUG:FULL -C link-arg=/INCREMENTAL:NO -C link-arg=/OPT:REF,ICF'},
        'source_file': 'crates/uv/src/lib.rs',
    },
    # Mid-size C++ compiled by MSVC cl.exe (/Z7) rather than clang-cl.
    'cmake': {
        'url': 'https://github.com/Kitware/CMake.git', 'tag': 'v3.31.12',
        'revision': '6acf7153156bb45038be62e79a32ed5a6ea2d00e',
        'cmake_source': '.', 'target': 'cmake', 'output': 'cmake.exe', 'compiler': 'cl',
        'cmake_args': ['-DBUILD_TESTING=OFF', '-DBUILD_CursesDialog=OFF', '-DBUILD_QtDialog=OFF'],
        'source_file': 'Source/cmakemain.cxx',
    },
    # A large template-heavy C++ program: the DuckDB shell without extensions,
    # compiled by MSVC as upstream's Windows releases are (clang-cl 22 rejects it).
    'duckdb': {
        'url': 'https://github.com/duckdb/duckdb.git', 'tag': 'v1.5.6',
        'revision': '069cc9f9b5be802405797faecc284961b07c70ef',
        'cmake_source': '.', 'target': 'shell', 'output': 'duckdb.exe', 'compiler': 'cl',
        'cmake_args': ['-DBUILD_EXTENSIONS=', '-DSKIP_EXTENSIONS=parquet;jemalloc;core_functions;json',
                       '-DBUILD_UNITTESTS=OFF', '-DBUILD_SHELL=ON', '-DENABLE_EXTENSION_AUTOLOADING=OFF',
                       '-DENABLE_EXTENSION_AUTOINSTALL=OFF'],
        'source_file': 'tools/shell/shell.cpp',
    },
}
# The upstream Release build compiles /GL and links /LTCG. Keep every other
# upstream choice (/Zi, /OPT:REF,NOICF); turn off only whole-program code
# generation, which the corpus excludes and lld-link cannot read.
CMAKE_CHECK = '''cmake_policy(VERSION 3.31)
math(EXPR value "6 * 7")
string(REGEX REPLACE "^([a-z]+)-.*$" "\\\\1" word "bald-linker")
list(APPEND items 3 1 2)
list(SORT items)
string(JOIN "," joined ${items})
if(NOT word STREQUAL "bald" OR NOT joined STREQUAL "1,2,3")
  message(FATAL_ERROR "unexpected ${word} ${joined}")
endif()
string(SHA256 digest "bald")
if(NOT digest MATCHES "^62cc")
  message(FATAL_ERROR "unexpected digest ${digest}")
endif()
message(STATUS "BALD_CMAKE_OK:${value}")
'''
CPYTHON_OVERRIDES = '''<Project>
  <ItemDefinitionGroup>
    <ClCompile><WholeProgramOptimization>false</WholeProgramOptimization></ClCompile>
    <Link><LinkTimeCodeGeneration>Default</LinkTimeCodeGeneration></Link>
    <Lib><LinkTimeCodeGeneration>false</LinkTimeCodeGeneration></Lib>
  </ItemDefinitionGroup>
</Project>
'''


def fixtures(root: Path, name: str) -> Path:
    directory = root / f'{name}-fixtures'
    directory.mkdir(exist_ok=True)
    if name == 'zstd':
        lines = [f'{i:05d} the quick brown fox jumps over the lazy dog βeta\n' for i in range(4000)]
        (directory / 'sample.txt').write_text(''.join(lines), encoding='utf-8')
        (directory / 'corrupt.zst').write_bytes(b'\x28\xb5\x2f\xfd' + b'not a zstd frame' * 4)
    if name == 'curl':
        (directory / 'message.txt').write_text('bald curl fixture\nβeta line\n', encoding='utf-8')
    if name == 'uv':
        (directory / 'requirements.in').write_text('# no dependencies\n', encoding='utf-8')
    if name == 'cmake':
        (directory / 'check.cmake').write_text(CMAKE_CHECK, encoding='utf-8')
    if name == 'cpython':
        (directory / 'check.py').write_text('''import ctypes, hashlib, json, re, sqlite3, sys, zlib
assert sys.version_info[:2] == (3, 13), sys.version
data = json.loads('{"value": 40, "text": "\\u03b2eta"}')
assert data["text"] == "\\u03b2eta" and re.fullmatch(r"\\d+", str(data["value"]))
assert zlib.decompress(zlib.compress(b"bald" * 64)) == b"bald" * 64
assert hashlib.sha256(b"bald").hexdigest().startswith("62cc")
assert ctypes.sizeof(ctypes.c_void_p) == 8
db = sqlite3.connect(":memory:")
db.execute("create table t(x)"); db.executemany("insert into t values(?)", [(1,), (1,)])
try:
    {}["missing"]
except KeyError as error:
    assert error.__traceback__ is not None
print("BALD_CPYTHON_OK:", data["value"] + db.execute("select sum(x) from t").fetchone()[0])
''', encoding='utf-8')
    return directory


def checkout(name: str, recipe: dict, root: Path, prepare) -> Path:
    source = root / name
    if not source.exists():
        prepare.run(['git', 'clone', '--depth', '1', '--branch', recipe['tag'], recipe['url'], str(source)],
                    root, root / f'{name}-fetch.log')
    if subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip() != recipe['revision']:
        raise ValueError(f'{name}: source revision differs; use a separate corpus root')
    # CPython's build fetches externals into an ignored directory; tracked files stay pristine.
    if subprocess.check_output(['git', '-C', str(source), 'status', '--porcelain', '--untracked-files=no'],
                               text=True).strip():
        raise ValueError(f'{name}: source checkout is dirty')
    return source


def prepare_cpython(recipe: dict, root: Path, llvm: Path, jobs: int, prepare) -> tuple[Path, list, dict]:
    source = checkout('cpython', recipe, root, prepare)
    prepare.shim(root)
    overrides = root / 'cpython-overrides.props'
    overrides.write_text(CPYTHON_OVERRIDES, encoding='utf-8')
    properties = [f'/p:ForceImportAfterCppTargets={overrides}', f'/p:LinkToolPath={root / "capture-bin"}',
                  '/p:LinkToolExe=link.exe', '/p:TrackFileAccess=false', f'/m:{jobs}',
                  # 3.13 pins VS 2022's v143; the host has VS 2026's v145.
                  '/p:BasePlatformToolset=v145']
    # build.bat needs each '='-bearing MSBuild option quoted exactly once.
    wrapper = root / 'cpython-build.cmd'
    wrapper.write_text('@call "{}" -p x64 -c Release -e {}\r\n'.format(
        source / 'PCbuild/build.bat', ' '.join(f'"{p}"' for p in properties)), encoding='utf-8')
    command = ['cmd', '/d', '/c', str(wrapper)]
    record = {'source': {key: recipe[key] for key in ('url', 'tag', 'revision')}, 'build': wrapper.read_text(),
              'overrides': CPYTHON_OVERRIDES, 'compiler': 'MSVC cl.exe from the loaded Visual Studio environment',
              'reference_linker': common.record(llvm / 'bin/lld-link.exe')}
    python = root / 'python/Scripts/python.exe'
    env = prepare.capture_environment(root, 'cpython', llvm, python)
    env.update(BALD_CAPTURE_MATCH=recipe['output'], BALD_CAPTURE_DIRECTORY=str(root / 'cpython-capture'),
               BALD_CAPTURE_PREPARATION=json.dumps(record))
    # build.bat runs its helper scripts by bare name from PCbuild.
    env.pop('NoDefaultCurrentDirectoryInExePath', None)
    prepare.run(command, source, root / 'cpython-build.log', env)
    output = source / 'PCbuild/amd64'
    host = {'executable': str(output / 'python.exe'),
            'environment': {'PYTHONHOME': str(source), 'PYTHONPATH': str(output), 'PYTHONNOUSERSITE': '1'}}
    # /Zi objects name compiler PDBs that a replay must read too.
    extra = [output / 'python.exe', *sorted((source / 'PCbuild/obj').glob('313amd64_Release/pythoncore/*.pdb'))]
    return source, command, {'output_name': recipe['output'], 'host': host, 'extra_inputs': extra}


def prepare_cargo(name: str, recipe: dict, root: Path, llvm: Path, jobs: int, prepare) -> tuple[Path, list]:
    source = checkout(name, recipe, root, prepare)
    prepare.shim(root)
    command = ['cargo', *recipe['cargo'], '-j', str(jobs)]
    record = {'source': {key: recipe[key] for key in ('url', 'tag', 'revision')}, 'build': command,
              'environment': recipe['cargo_env'], 'compiler': {'rustc': subprocess.check_output(['rustc', '-Vv'], text=True)},
              'reference_linker': common.record(llvm / 'bin/lld-link.exe')}
    env = prepare.capture_environment(root, name, llvm, root / 'python/Scripts/python.exe')
    env.update(recipe['cargo_env'], BALD_CAPTURE_MATCH=recipe['output'],
               BALD_CAPTURE_DIRECTORY=str(root / f'{name}-capture'), BALD_CAPTURE_PREPARATION=json.dumps(record),
               CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=str(root / 'capture-bin/link.exe'))
    prepare.run(command, source, root / f'{name}-build.log', env)
    return source, command


def prepare_cmake(name: str, recipe: dict, root: Path, llvm: Path, jobs: int, prepare) -> tuple[Path, list]:
    python = prepare.cmake_python(root, name)
    source = checkout(name, recipe, root, prepare)
    prepare.shim(root)
    build = root / f'{name}-build'
    cmake = python.parent / 'cmake.exe'
    # MSVC cl.exe from the loaded Visual Studio environment, or LLVM's clang-cl.
    compiler = 'cl.exe' if recipe.get('compiler') == 'cl' else str(llvm / 'bin/clang-cl.exe')
    configure = [str(cmake), '-G', 'Ninja', '-S', str(source / recipe['cmake_source']), '-B', str(build),
                 *RELWITHDEBINFO, '-DCMAKE_C_COMPILER=' + compiler, '-DCMAKE_CXX_COMPILER=' + compiler,
                 '-DCMAKE_LINKER=' + str(root / 'capture-bin/lld-link.exe'), *recipe['cmake_args']]
    env = prepare.capture_environment(root, name, llvm, python)
    env['PATH'] = str(python.parent) + os.pathsep + env['PATH']
    env.update(BALD_CAPTURE_NAME=name, BALD_CAPTURE_MATCH=recipe['output'],
               BALD_CAPTURE_DIRECTORY=str(root / f'{name}-capture'),
               BALD_CAPTURE_PREPARATION=json.dumps(preparation(name, recipe, llvm, configure)))
    prepare.run(configure, root, root / f'{name}-configure.log', env)
    command = [str(cmake), '--build', str(build), '--target', recipe['target'], '-j', str(jobs), '--', '-d', 'keeprsp']
    prepare.run(command, root, root / f'{name}-build.log', env)
    return source, command


def preparation(name: str, recipe: dict, llvm: Path, configure: list) -> dict:
    compiler = Path(shutil.which('cl.exe')) if recipe.get('compiler') == 'cl' else llvm / 'bin/clang-cl.exe'
    return {'source': {key: recipe[key] for key in ('url', 'tag', 'revision')}, 'configure': configure,
            'compiler': common.record(compiler),
            'reference_linker': common.record(llvm / 'bin/lld-link.exe'), 'cmake': '3.31.6', 'ninja': '1.11.1.4'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--only', nargs='+', choices=list(RECIPES), default=list(RECIPES))
    parser.add_argument('--jobs', type=int, default=24)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Prepare on native Windows after loading windows-env.ps1')
    prepare = load_script('prepare-windows-apps.py', 'prepare_apps')
    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    for name in args.only:
        recipe = RECIPES[name]
        manifest_path = root / f'{name}-capture/capture.json'
        if manifest_path.exists() and json.loads(manifest_path.read_text()).get('prepared'):
            common.verify_inputs(json.loads(manifest_path.read_text()))
            print('PREPARED', manifest_path, flush=True)
            continue
        extra = {}
        if name == 'cpython':
            source, command, extra = prepare_cpython(recipe, root, args.llvm, args.jobs, prepare)
        elif 'cargo' in recipe:
            source, command = prepare_cargo(name, recipe, root, args.llvm, args.jobs, prepare)
        else:
            source, command = prepare_cmake(name, recipe, root, args.llvm, args.jobs, prepare)
            if 'host' in recipe:
                host = root / f'{name}-build' / recipe['host']
                extra = {'output_name': recipe['output'], 'host': {'executable': str(host)}, 'extra_inputs': [host]}
        if not manifest_path.exists():
            raise ValueError(f'No final {name} link was captured; inspect the build linker configuration')
        manifest = json.loads(manifest_path.read_text())
        if manifest.get('reference_exit_code') != 0:
            raise ValueError(f'{name}: reference link failed')
        fixture = fixtures(root, name)
        manifest.update(prepared=True,
                        source={**manifest['preparation']['source'], 'directory': str(source), 'build_command': command},
                        configuration={'architecture': 'x86_64', 'lto': False, 'debug': 'full PDB', 'gc': True,
                                       'icf': True, 'incremental': False},
                        fixture_directory=str(fixture), compiler=manifest['preparation']['compiler'],
                        preparation_script=common.record(Path(__file__).resolve()))
        if extra:
            manifest.update(output_name=extra['output_name'], host=extra['host'])
            manifest['inputs'] += [common.record(p) for p in extra['extra_inputs']]
        manifest['inputs'] += [common.record(p) for p in sorted(fixture.iterdir()) if p.is_file()]
        manifest['inputs'].append(common.record(source / recipe['source_file']))
        manifest['inputs'] = list({item['path']: item for item in manifest['inputs']}.values())
        manifest['input_content_sha256'] = common.content_identity(manifest['inputs'])
        save_json(manifest_path, manifest)
        print('CAPTURE', manifest_path, len(manifest['inputs']), 'preserved inputs', flush=True)


if __name__ == '__main__':
    main()
