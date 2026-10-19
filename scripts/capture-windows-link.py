#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Linker shim used only while preparing the native application corpus.

Flatten temporary response files and copy explicit link inputs before the
compiler can delete them. Forward the original invocation to the reference
linker. Only the selected final executable becomes a corpus workload.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import windows_app_common as common
from script_support import save_json


def capture(values: list[str], cwd: Path, directory: Path, name: str) -> None:
    inputs = directory / 'inputs'
    inputs.mkdir(parents=True, exist_ok=True)
    rewritten = []
    paths = set()
    lib_dirs = [Path(p).resolve() for p in os.environ.get('LIB', '').split(';') if p]
    for value in values:
        item = common.option(value)
        if item and item[0] == 'libpath':
            lib_dirs.append((cwd / item[1]).resolve())
    for value in values:
        item = common.option(value)
        prefix = ''
        path = None
        if item and item[0] in ('natvis', 'def', 'manifestinput'):
            prefix = '/' + item[0] + ':'
            path = (cwd / item[1]).resolve()
        elif not item:
            path = (cwd / value).resolve()
            if not path.is_file() and path.suffix.lower() == '.lib':
                path = next((d / value for d in lib_dirs if (d / value).is_file()), path)
        if path is not None:
            if not path.is_file():
                raise ValueError(f'Missing captured input: {value}')
            digest = common.sha256(path)
            # Preserve archive basenames: embedded /DEFAULTLIB:name.lib must
            # recognize an explicitly supplied library after capture too.
            destination = inputs / digest / path.name
            destination.parent.mkdir(exist_ok=True)
            if not destination.exists():
                shutil.copyfile(path, destination)
            if common.sha256(destination) != digest:
                raise ValueError(f'Corrupt input copy: {destination}')
            rewritten.append(prefix + str(destination))
            paths.add(destination)
        else:
            rewritten.append(value)
    # Resolve embedded /DEFAULTLIB directives in an explicit, recorded search
    # path. Include compiler type-server PDBs beside the import/static libraries.
    for directory_path in dict.fromkeys(lib_dirs):
        rewritten.append('/LIBPATH:' + str(directory_path))
        paths.update(directory_path.glob('*.lib'))
        paths.update(directory_path.glob('*.pdb'))
    save_json(directory / 'capture.json', {
        'schema': common.SCHEMA, 'name': name, 'prepared': False,
        'cwd': str(cwd), 'original_arguments': values, 'arguments': rewritten,
        'inputs': [common.record(p) for p in sorted(paths)],
        'lib_environment': os.environ.get('LIB', ''),
        'preparation': json.loads(os.environ.get('BALD_CAPTURE_PREPARATION', '{}')),
    })


def main() -> None:
    values = sys.argv[1:]
    if values[:1] == ['--']:
        values = values[1:]
    cwd = Path.cwd()
    flat = common.expand(values, cwd)
    output = common.output_path(flat, cwd)
    name = os.environ.get('BALD_CAPTURE_NAME', '')
    match = os.environ.get('BALD_CAPTURE_MATCH', '')
    selected = output is not None and match and output.name == match
    if selected:
        capture(flat, cwd, Path(os.environ['BALD_CAPTURE_DIRECTORY']), name)
    result = subprocess.run([os.environ['BALD_CAPTURE_REAL_LINKER'], *values], check=False)
    if selected:
        path = Path(os.environ['BALD_CAPTURE_DIRECTORY']) / 'capture.json'
        report = json.loads(path.read_text())
        report['reference_exit_code'] = result.returncode
        save_json(path, report)
    sys.exit(result.returncode)


if __name__ == '__main__':
    main()
