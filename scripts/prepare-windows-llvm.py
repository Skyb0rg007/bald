#!/usr/bin/env python3
"""Prepare pinned Clang and LLD application links on native Windows.

This builds the programs being measured; the installed LLVM remains the
compiler/reference linker. Captured inputs and build caches stay on Windows.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

import windows_app_common as common

TAG = 'llvmorg-22.1.8'
REVISION = 'ca7933e47d3a3451d81e72ac174dcb5aa28b59d1'
URL = 'https://github.com/llvm/llvm-project.git'
SOURCE_FILES = {'clang': 'clang/tools/driver/driver.cpp', 'lld': 'lld/tools/lld/lld.cpp'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--only', nargs='+', choices=list(SOURCE_FILES), default=list(SOURCE_FILES))
    parser.add_argument('--jobs', type=int, default=24)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Prepare on native Windows after loading windows-env.ps1')
    spec = importlib.util.spec_from_file_location('prepare_apps', Path(__file__).with_name('prepare-windows-apps.py'))
    prepare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prepare)
    root = args.root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    python = root / 'python/Scripts/python.exe'
    if not python.is_file():
        prepare.run(['uv', 'venv', '--python', '3.13', str(root / 'python')], root, root / 'python-setup.log')
    prepare.run(['uv', 'pip', 'install', '--python', str(python), 'cmake==3.31.6', 'ninja==1.11.1.4'],
                root, root / 'llvm-tools-setup.log')
    source = root / 'llvm-project'
    if not source.exists():
        prepare.run(['git', 'clone', '--depth', '1', '--branch', TAG, URL, str(source)], root, root / 'llvm-fetch.log')
    if subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip() != REVISION:
        raise ValueError('LLVM source revision differs; use a separate corpus root')
    if subprocess.check_output(['git', '-C', str(source), 'status', '--porcelain'], text=True).strip():
        raise ValueError('LLVM source checkout is dirty')
    prepare.shim(root)
    build = root / 'llvm-build'
    env = prepare.capture_environment(root, 'clang', args.llvm, python)
    env['PATH'] = str(python.parent) + os.pathsep + env['PATH']
    cmake = python.parent / 'cmake.exe'
    configure = [str(cmake), '-G', 'Ninja', '-S', str(source / 'llvm'), '-B', str(build),
                 '-DCMAKE_BUILD_TYPE=RelWithDebInfo', '-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded',
                 '-DCMAKE_C_COMPILER=' + str(args.llvm / 'bin/clang-cl.exe'),
                 '-DCMAKE_CXX_COMPILER=' + str(args.llvm / 'bin/clang-cl.exe'),
                 '-DCMAKE_LINKER=' + str(root / 'capture-bin/lld-link.exe'),
                 '-DCMAKE_C_FLAGS_RELWITHDEBINFO=/O2 /Ob2 /DNDEBUG /Z7',
                 '-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=/O2 /Ob2 /DNDEBUG /Z7',
                 '-DCMAKE_EXE_LINKER_FLAGS_RELWITHDEBINFO=/DEBUG:FULL /INCREMENTAL:NO /OPT:REF,ICF',
                 '-DLLVM_ENABLE_PROJECTS=clang;lld', '-DLLVM_TARGETS_TO_BUILD=X86',
                 '-DLLVM_ENABLE_LTO=OFF', '-DLLVM_INCLUDE_TESTS=OFF', '-DLLVM_INCLUDE_BENCHMARKS=OFF',
                 '-DLLVM_ENABLE_ZLIB=OFF', '-DLLVM_ENABLE_ZSTD=OFF', '-DLLVM_ENABLE_LIBXML2=OFF',
                 '-DLLVM_ENABLE_LIBEDIT=OFF', '-DLLVM_ENABLE_ASSERTIONS=OFF']
    recipe = {'source': {'url': URL, 'tag': TAG, 'revision': REVISION}, 'configure': configure,
              'compiler': common.record(args.llvm / 'bin/clang-cl.exe'),
              'reference_linker': common.record(args.llvm / 'bin/lld-link.exe'),
              'cmake': '3.31.6', 'ninja': '1.11.1.4'}
    for name in args.only:
        manifest_path = root / f'{name}-capture/capture.json'
        if manifest_path.exists():
            previous = json.loads(manifest_path.read_text())
            if previous.get('preparation') != recipe:
                raise ValueError(f'{name}: recipe differs; use a separate corpus root')
            if previous.get('prepared'):
                common.verify_inputs(previous)
                continue
        env.update(BALD_CAPTURE_NAME=name, BALD_CAPTURE_MATCH=name + '.exe',
                   BALD_CAPTURE_DIRECTORY=str(root / f'{name}-capture'),
                   BALD_CAPTURE_PREPARATION=json.dumps(recipe))
        prepare.run(configure, root, root / 'llvm-configure.log', env)
        command = [str(cmake), '--build', str(build), '--target', name, '-j', str(args.jobs), '--', '-d', 'keeprsp']
        prepare.run(command, root, root / f'{name}-build.log', env)
        if not manifest_path.exists():
            raise ValueError(f'No final {name} link was captured; inspect the CMake linker configuration')
        manifest = json.loads(manifest_path.read_text())
        if manifest.get('reference_exit_code') != 0:
            raise ValueError(f'{name}: reference link failed')
        fixture = root / f'{name}-fixtures'
        fixture.mkdir(exist_ok=True)
        (fixture / 'compile.cpp').write_text('template<int N> struct Sum { static constexpr int value = N + Sum<N-1>::value; };\n'
                                            'template<> struct Sum<0> { static constexpr int value = 0; };\n'
                                            'static_assert(Sum<8>::value == 36);\n'
                                            'extern "C" int answer() { return Sum<8>::value + 6; }\n')
        (fixture / 'invalid.cpp').write_text('static_assert(false, "BALD_EXPECTED_DIAGNOSTIC");\n')
        if name == 'lld':
            (fixture / 'entry.c').write_text('__declspec(dllimport) void __stdcall ExitProcess(unsigned);\n'
                                            'void mainCRTStartup(void) { ExitProcess(42); }\n')
            prepare.run([str(args.llvm / 'bin/clang-cl.exe'), '/nologo', '/c', '/O2', '/Z7',
                         str(fixture / 'entry.c'), '/Fo' + str(fixture / 'entry.obj')], root, root / 'lld-fixture-build.log')
            # Resolve the SDK dependency explicitly so functional checks need no LIB environment.
            library = next(Path(p) / 'kernel32.lib' for p in env['LIB'].split(';') if p and (Path(p) / 'kernel32.lib').is_file())
            import shutil
            shutil.copyfile(library, fixture / 'kernel32.lib')
        manifest.update(prepared=True, source={**recipe['source'], 'directory': str(source), 'build_command': command},
                        configuration={'architecture': 'x86_64', 'lto': False, 'debug': 'full PDB', 'gc': True,
                                       'icf': True, 'incremental': False, 'llvm_targets': ['X86']},
                        fixture_directory=str(fixture), compiler=recipe['compiler'],
                        preparation_script=common.record(Path(__file__).resolve()))
        manifest['inputs'] += [common.record(p) for p in sorted(fixture.iterdir()) if p.is_file()]
        manifest['inputs'].append(common.record(source / SOURCE_FILES[name]))
        manifest['inputs'] = list({item['path']: item for item in manifest['inputs']}.values())
        manifest['input_content_sha256'] = common.content_identity(manifest['inputs'])
        common.save(manifest_path, manifest)
        print('CAPTURE', manifest_path, len(manifest['inputs']), 'preserved inputs', flush=True)


if __name__ == '__main__':
    main()
