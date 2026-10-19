#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Prepare pinned Godot, ripgrep and SQLite native link reproductions.

Run via uv in scripts/windows-env.ps1. Sources, compiler caches and captured
inputs stay on Windows outside the repo. Builds happen only in preparation;
bench-windows-apps.py invokes linkers directly on the preserved inputs.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request
import zipfile

import windows_app_common as common
from script_support import save_json

PINS = {
    'godot': ('https://github.com/godotengine/godot.git', '4.4.1-stable',
              '49a5bc7b616bd04689a2c89e89bda41f50241464'),
    'ripgrep': ('https://github.com/BurntSushi/ripgrep.git', '15.1.0',
                'af60c2de9d85e7f3d81c78601669468cf02dabab'),
}
SQLITE_URL = 'https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip'
SQLITE_SHA256 = '1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032'
GODOT_FLAGS = ['platform=windows', 'target=editor', 'arch=x86_64', 'use_llvm=yes',
               'debug_symbols=yes', 'optimize=speed', 'lto=none', 'd3d12=no',
               'windows_subsystem=console', 'incremental_link=no', 'linkflags=/OPT:ICF', 'verbose=yes']
RUST_FLAGS = '-C debuginfo=2 -C lto=off -C link-arg=/DEBUG:FULL -C link-arg=/INCREMENTAL:NO -C link-arg=/OPT:REF,ICF'
SQLITE_FLAGS = ['/nologo', '/c', '/O2', '/Z7', '/MD', '/Gy', '/Gw', '/DNDEBUG',
                '/DSQLITE_THREADSAFE=1', '/DSQLITE_ENABLE_FTS5', '/DSQLITE_ENABLE_RTREE']


def run(command, cwd, log, env=None):
    print('RUN', subprocess.list2cmdline([str(a) for a in command]), flush=True)
    with log.open('wb') as output:
        process = subprocess.run(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT)
    if process.returncode:
        raise RuntimeError(f'Preparation failed ({process.returncode}); see {log}')


def checkout(root: Path, name: str) -> Path:
    url, tag, revision = PINS[name]
    source = root / name
    if not source.exists():
        run(['git', 'clone', '--depth', '1', '--branch', tag, url, str(source)], root, root / f'{name}-fetch.log')
    actual = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    if actual != revision:
        raise ValueError(f'{source} is at {actual}, expected {revision}; preserve the existing checkout')
    if subprocess.check_output(['git', '-C', str(source), 'diff', 'HEAD', '--name-only'], text=True).strip():
        raise ValueError(f'{source} has modified source files')
    return source


def capture_environment(root: Path, name: str, llvm: Path, python: Path) -> dict:
    env = dict(os.environ)
    env.update(BALD_CAPTURE_PYTHON=str(python),
               BALD_CAPTURE_SCRIPT=str(Path(__file__).with_name('capture-windows-link.py')),
               BALD_CAPTURE_REAL_LINKER=str(llvm / 'bin/lld-link.exe'),
               BALD_CAPTURE_NAME=name, BALD_CAPTURE_DIRECTORY=str(root / f'{name}-capture'),
               BALD_CAPTURE_MATCH='rg.exe' if name == 'ripgrep' else 'godot.windows.editor.x86_64.llvm.exe')
    env['PATH'] = str(root / 'capture-bin') + os.pathsep + env['PATH']
    env['LIB'] = str(llvm / 'lib/clang/22/lib/windows') + ';' + env.get('LIB', '')
    return env


def shim(root: Path) -> None:
    directory = root / 'capture-bin'
    directory.mkdir(exist_ok=True)
    source = directory / 'capture.rs'
    text = '''use std::{env,process::{Command,exit}};
fn main() {
 let status=Command::new(env::var_os("BALD_CAPTURE_PYTHON").expect("capture Python"))
  .arg(env::var_os("BALD_CAPTURE_SCRIPT").expect("capture script"))
  .arg("--").args(env::args_os().skip(1)).status().expect("run capture");
 exit(status.code().unwrap_or(1));
}
'''
    # A shim may be running in another compiler preparation. Build once, never
    # replace an in-use executable as a side effect of selecting another app.
    if not (directory / 'link.exe').is_file():
        source.write_text(text)
        run(['rustc', str(source), '-O', '-o', str(directory / 'link.exe')], root, directory / 'build.log')
    if not (directory / 'lld-link.exe').is_file():
        shutil.copyfile(directory / 'link.exe', directory / 'lld-link.exe')


def fixtures(root: Path) -> Path:
    directory = root / 'fixtures'
    directory.mkdir(exist_ok=True)
    (directory / 'search.txt').write_text('alpha\nneedle one\nβeta\nneedle two\n', encoding='utf-8')
    (directory / 'project.godot').write_text('config_version=5\n[application]\nconfig/name="Bald linker validation"\n')
    (directory / 'check.gd').write_text('''extends SceneTree
func _initialize():
    var packed = load("res://probe.tscn") as PackedScene
    assert(packed != null)
    var node = packed.instantiate()
    assert(node.name == "LinkerProbe")
    assert(Vector3(1, 2, 3).dot(Vector3(4, 5, 6)) == 32)
    var parsed = JSON.parse_string('{"value":42,"text":"βeta"}')
    assert(parsed.value == 42 and parsed.text == "βeta")
    node.free()
    print("BALD_GODOT_OK:42")
    quit()
''', encoding='utf-8')
    (directory / 'probe.tscn').write_text('[gd_scene format=3]\n[node name="LinkerProbe" type="Node2D"]\n')
    return directory


def finalize(root: Path, name: str, source: Path, config: dict, llvm: Path, fixture: Path) -> None:
    path = root / f'{name}-capture/capture.json'
    report = json.loads(path.read_text())
    if report.get('reference_exit_code') != 0:
        raise RuntimeError(f'Reference build did not link successfully: {name}')
    report.update(source=config, configuration={'architecture': 'x86_64', 'lto': False,
                  'debug': 'full PDB', 'gc': True, 'icf': True, 'incremental': False},
                  preparation_script=common.record(Path(__file__).resolve()),
                  compiler=common.record(llvm / 'bin/clang-cl.exe'), fixture_directory=str(fixture))
    if name == 'ripgrep':
        report['compiler'] = {'rustc': subprocess.check_output(['rustc', '-Vv'], text=True),
                              'rustflags': RUST_FLAGS}
    report['inputs'] += [common.record(p) for p in sorted(fixture.iterdir()) if p.is_file()]
    source_file = source / {'godot': 'main/main.cpp', 'ripgrep': 'crates/core/main.rs', 'sqlite': 'shell.c'}[name]
    report['inputs'].append(common.record(source_file))
    report['inputs'] = list({item['path']: item for item in report['inputs']}.values())
    report['input_content_sha256'] = common.content_identity(report['inputs'])
    report['prepared'] = True
    save_json(path, report)
    print('CAPTURE', path, len(report['inputs']), 'preserved inputs', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(r'D:\bald-workloads'))
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--only', nargs='+', choices=['godot', 'ripgrep', 'sqlite'], default=['godot', 'ripgrep', 'sqlite'])
    parser.add_argument('--jobs', type=int, default=24)
    parser.add_argument('--finalize-only', action='store_true', help='Finalize already successful captured builds')
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Prepare on native Windows after loading windows-env.ps1')
    root = args.root.resolve(); root.mkdir(parents=True, exist_ok=True)
    python = root / 'python/Scripts/python.exe'
    if not python.is_file():
        run(['uv', 'venv', '--managed-python', '--python', '3.13', str(root / 'python')], root, root / 'python-setup.log')
    if 'godot' in args.only and not args.finalize_only:
        run(['uv', 'pip', 'install', '--python', str(python), 'scons==4.10.1'], root, root / 'scons-setup.log')
    shim(root)
    fixture = fixtures(root)
    for name in args.only:
        capture_path = root / f'{name}-capture/capture.json'
        if name in PINS:
            source = checkout(root, name)
            url, tag, revision = PINS[name]
            config = {'url': url, 'tag': tag, 'revision': revision, 'directory': str(source)}
        else:
            archive = root / 'sqlite-amalgamation-3500400.zip'
            if not archive.exists():
                urllib.request.urlretrieve(SQLITE_URL, archive)
            if common.sha256(archive) != SQLITE_SHA256:
                raise ValueError('SQLite source archive checksum mismatch')
            source = root / 'sqlite-amalgamation-3500400'
            if not source.exists():
                with zipfile.ZipFile(archive) as zip_file:
                    for member in zip_file.namelist():
                        if not (root / member).resolve().is_relative_to(root):
                            raise ValueError('Invalid source archive member')
                    zip_file.extractall(root)
            with zipfile.ZipFile(archive) as zip_file:
                for member in zip_file.infolist():
                    if not member.is_dir() and (root / member.filename).read_bytes() != zip_file.read(member):
                        raise ValueError(f'SQLite source differs from pinned archive: {member.filename}')
            config = {'url': SQLITE_URL, 'archive_sha256': SQLITE_SHA256, 'version': '3.50.4', 'directory': str(source)}
        recipe = {'source': config, 'godot_flags': GODOT_FLAGS if name == 'godot' else None,
                  'rustflags': RUST_FLAGS if name == 'ripgrep' else None,
                  'sqlite_flags': SQLITE_FLAGS if name == 'sqlite' else None,
                  'scons': '4.10.1' if name == 'godot' else None,
                  'rustc': subprocess.check_output(['rustc', '-Vv'], text=True) if name == 'ripgrep' else None,
                  'compiler': common.record(args.llvm / 'bin/clang-cl.exe'),
                  'reference_linker': common.record(args.llvm / 'bin/lld-link.exe')}
        successful = capture_path.is_file() and json.loads(capture_path.read_text()).get('reference_exit_code') == 0
        if successful:
            previous = json.loads(capture_path.read_text())
            if previous.get('preparation') != recipe:
                raise ValueError(f'{name}: captured build recipe differs; prepare a separate corpus root')
            if previous.get('prepared'):
                common.verify_inputs(previous)
                config = previous['source']
        if not successful and args.finalize_only:
            raise RuntimeError(f'No successful captured build to finalize: {name}')
        if not successful:
            env = capture_environment(root, name, args.llvm, python)
            env['BALD_CAPTURE_PREPARATION'] = json.dumps(recipe)
            if name == 'godot':
                command = [str(python), '-m', 'SCons', f'-j{args.jobs}', *GODOT_FLAGS]
                run(command, source, root / 'godot-build.log', env)
                config['build_command'] = command
            elif name == 'ripgrep':
                env['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'] = str(root / 'capture-bin/link.exe')
                env['RUSTFLAGS'] = RUST_FLAGS
                env['CARGO_PROFILE_RELEASE_DEBUG'] = '2'
                env['CARGO_PROFILE_RELEASE_LTO'] = 'false'
                env['CARGO_INCREMENTAL'] = '0'
                command = ['cargo', 'build', '--locked', '--release', '--bin', 'rg', '-j', str(args.jobs)]
                run(command, source, root / 'ripgrep-build.log', env)
                config['build_command'] = command
            else:
                directory = root / 'sqlite-capture'; directory.mkdir(exist_ok=True)
                for stem in ('sqlite3', 'shell'):
                    run([str(args.llvm / 'bin/clang-cl.exe'), *SQLITE_FLAGS, str(source / f'{stem}.c'),
                         f'/Fo{directory / (stem + ".obj")}'], source, root / f'sqlite-{stem}-build.log')
                values = [str(directory / (stem + '.obj')) for stem in ('shell', 'sqlite3')]
                values += ['/NOLOGO', '/MACHINE:X64', '/SUBSYSTEM:CONSOLE', '/DEBUG:FULL', '/INCREMENTAL:NO',
                           '/OPT:REF,ICF', f'/OUT:{directory / "sqlite-reference.exe"}',
                           f'/PDB:{directory / "sqlite-reference.pdb"}', 'kernel32.lib', 'shell32.lib', 'advapi32.lib']
                env['BALD_CAPTURE_MATCH'] = 'sqlite-reference.exe'
                run([str(python), str(Path(__file__).with_name('capture-windows-link.py')), '--', *values],
                    source, root / 'sqlite-link.log', env)
                config['compile_flags'] = SQLITE_FLAGS
        finalize(root, name, source, config, args.llvm, fixture)


def cmake_python(root: Path, name: str) -> Path:
    """Provision the pinned CMake/Ninja environment for native Windows captures."""
    root.mkdir(parents=True, exist_ok=True)
    python = root / 'python/Scripts/python.exe'
    if not python.is_file():
        run(['uv', 'venv', '--managed-python', '--python', '3.13', str(root / 'python')], root, root / 'python-setup.log')
    run(['uv', 'pip', 'install', '--python', str(python), 'cmake==3.31.6', 'ninja==1.11.1.4'],
        root, root / f'{name}-tools-setup.log')
    return python

if __name__ == '__main__':
    main()
