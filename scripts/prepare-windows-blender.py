#!/usr/bin/env python3
"""Build and capture Blender 4.5.3 with native objects and a full Windows PDB."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess

import windows_app_common as common

URL = 'https://projects.blender.org/blender/blender.git'
REVISION = '67807e1800cc48cc7bff3c793525e1179a4d64ca'
DEPENDENCIES = 'a5426d2cc41dddeaea3dfa150c24798e02f757fc'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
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
                root, root / 'blender-tools-setup.log')
    source = root / 'blender'
    if not source.exists():
        prepare.run(['git', 'clone', '--depth', '1', '--branch', 'v4.5.3', URL, str(source)], root, root / 'blender-fetch.log')
    if subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip() != REVISION:
        raise ValueError('Blender revision differs; use a separate corpus root')
    prepare.run(['git', '-C', str(source), '-c', 'submodule.lib/windows_x64.update=checkout',
                 'submodule', 'update', '--init', '--depth', '1', 'lib/windows_x64'], root, root / 'blender-dependencies.log')
    dependency = source / 'lib/windows_x64'
    if subprocess.check_output(['git', '-C', str(dependency), 'rev-parse', 'HEAD'], text=True).strip() != DEPENDENCIES:
        raise ValueError('Blender dependencies differ from the pinned revision')
    for checkout in (source, dependency):
        if subprocess.check_output(['git', '-C', str(checkout), 'status', '--porcelain'], text=True).strip():
            raise ValueError(f'Dirty source checkout: {checkout}')
    prepare.shim(root)
    build = root / 'blender-build'
    env = prepare.capture_environment(root, 'blender', args.llvm, python)
    env.update(BALD_CAPTURE_MATCH='blender.exe')
    env['PATH'] = str(python.parent) + os.pathsep + env['PATH']
    cmake = python.parent / 'cmake.exe'
    configure = [str(cmake), '-G', 'Ninja', '-S', str(source), '-B', str(build),
                 '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded',
                 '-DCMAKE_C_COMPILER=' + str(args.llvm / 'bin/clang-cl.exe'),
                 '-DCMAKE_CXX_COMPILER=' + str(args.llvm / 'bin/clang-cl.exe'),
                 '-DCMAKE_LINKER=' + str(root / 'capture-bin/lld-link.exe'),
                 '-DWITH_WINDOWS_RELEASE_PDB=ON', '-DWITH_WINDOWS_STRIPPED_PDB=OFF',
                 '-DWITH_COMPILER_PRECOMPILED_HEADERS=OFF', '-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF',
                 '-DWITH_UNITY_BUILD=OFF', '-DWITH_CYCLES_CUDA_BINARIES=OFF',
                 '-DWITH_CYCLES_HIP_BINARIES=OFF', '-DWITH_CYCLES_ONEAPI_BINARIES=OFF',
                 '-DWITH_GTESTS=OFF']
    recipe = {'source': {'url': URL, 'tag': 'v4.5.3', 'revision': REVISION, 'windows_dependencies': DEPENDENCIES},
              'configure': configure, 'compiler': common.record(args.llvm / 'bin/clang-cl.exe'),
              'reference_linker': common.record(args.llvm / 'bin/lld-link.exe'), 'cmake': '3.31.6', 'ninja': '1.11.1.4'}
    path = root / 'blender-capture/capture.json'
    if path.exists():
        previous = json.loads(path.read_text())
        if previous.get('preparation') != recipe:
            raise ValueError('Blender recipe differs; use a separate corpus root')
        if previous.get('prepared'):
            common.verify_inputs(previous)
            return
    env['BALD_CAPTURE_PREPARATION'] = json.dumps(recipe)
    prepare.run(configure, root, root / 'blender-configure.log', env)
    command = [str(cmake), '--build', str(build), '--target', 'install', '-j', str(args.jobs), '--', '-d', 'keeprsp']
    prepare.run(command, root, root / 'blender-build.log', env)
    manifest = json.loads(path.read_text())
    if manifest.get('reference_exit_code') != 0:
        raise ValueError('Blender reference link failed')
    fixture = root / 'blender-fixtures'
    fixture.mkdir(exist_ok=True)
    (fixture / 'check.py').write_text('''import bpy
from mathutils import Vector
assert Vector((1, 2, 3)).dot(Vector((4, 5, 6))) == 32
bpy.ops.mesh.primitive_cube_add()
obj = bpy.context.object
assert len(obj.data.vertices) == 8
modifier = obj.modifiers.new('BaldProbe', 'SUBSURF')
modifier.levels = 1
evaluated = obj.evaluated_get(bpy.context.evaluated_depsgraph_get())
mesh = evaluated.to_mesh()
assert len(mesh.vertices) == 26
evaluated.to_mesh_clear()
print('BALD_BLENDER_OK:26')
''')
    runtime = build / 'bin'
    manifest.update(prepared=True, source={**recipe['source'], 'directory': str(source), 'build_command': command},
                    configuration={'architecture': 'x86_64', 'lto': False, 'debug': 'full PDB', 'gc': True,
                                   'icf': True, 'incremental': False}, runtime_directory=str(runtime),
                    fixture_directory=str(fixture), compiler=recipe['compiler'],
                    preparation_script=common.record(Path(__file__).resolve()))
    support = [p for p in runtime.rglob('*') if p.is_file() and p.suffix.lower() not in {'.exe', '.pdb', '.lib', '.exp'}]
    manifest['inputs'] += [common.record(p) for p in [*support, fixture / 'check.py', source / 'source/creator/creator.cc']]
    manifest['inputs'] = list({item['path']: item for item in manifest['inputs']}.values())
    manifest['input_content_sha256'] = common.content_identity(manifest['inputs'])
    common.save(path, manifest)
    print('CAPTURE', path, len(manifest['inputs']), 'preserved inputs', flush=True)


if __name__ == '__main__':
    main()
