#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Rebuild all 15 normal and five large Wasm captures, without historical files.

This is a new corpus generation: workload shapes follow the retained September
documentation, but input bytes are not asserted equal to the lost captures.
Use pinned Rust 1.97.1 (including wasm32-wasip1), native LLVM tools, Node 24,
and WASI SDK 33. Compilation/downloads never enter scorecard measurement.
"""
import argparse
import json
from pathlib import Path
import subprocess

from prepare_wasm_tools import executable
import wasm_benchmark_suite as suite
from wasm_capture import Builder, GENERATION
import wasm_capture_applications as applications
import wasm_capture_fixtures as fixtures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--arms', type=Path, required=True)
    for name, default in [('clang', 'clang-18'), ('cxx', 'clang++-18'), ('ar', 'llvm-ar-18'),
                          ('lld', 'wasm-ld'), ('node', 'node'), ('rustc', 'rustc'), ('cargo', 'cargo')]:
        parser.add_argument('--'+name, default=default)
    parser.add_argument('--wasi-sdk', type=Path, required=True)
    parser.add_argument('--offline', action='store_true', help='reuse checksum-verified sources and Cargo cache')
    parser.add_argument('--part', choices=['normal', 'large', 'applications'], action='append',
                        help='diagnostic preparation only; default builds all 20 required captures')
    args = parser.parse_args()
    directory = args.directory.resolve()
    # Refuse to mix new objects with captures from an earlier invocation.
    directory.mkdir(parents=True, exist_ok=True)
    if any(not path.name.endswith('.tar.gz') for path in directory.iterdir()):
        parser.error('capture directory must be empty except for checksum-verified source archives')
    tools = {name: executable(getattr(args, name)) for name in ('clang', 'cxx', 'ar', 'lld', 'node', 'rustc', 'cargo')}
    config = json.loads(args.arms.read_text())
    builder = Builder(directory, tools, config.get('arms', config), args.offline)
    for path in [Path(__file__), Path(fixtures.__file__), Path(applications.__file__), args.arms,
                 Path(suite.__file__), Path(__file__).with_name('prepare_wasm_tools.py')]:
        builder.track(path)
    parts = args.part or ['normal', 'large', 'applications']
    if 'normal' in parts:
        fixtures.normal(builder)
    if 'large' in parts:
        fixtures.large(builder)
    if 'applications' in parts:
        applications.rust_applications(builder, tools['cargo'])
        applications.zlib(builder, args.wasi_sdk.resolve())
    if not args.part:
        suite.require_cases(builder.cases, (*suite.CAPTURED, *suite.LARGE), exact=True)
    builder.save(directory/'normal.json', suite.CAPTURED)
    builder.save(directory/'large.json', suite.LARGE)
    (directory/'preparation.json').write_text(json.dumps({
        'corpus_generation': GENERATION, 'commands': builder.commands, 'parts': parts,
        'versions': {name: subprocess.check_output([tool, '--version'], text=True).splitlines()[0]
                     for name, tool in tools.items()}}, indent=2)+'\n')
    print(f'{len(builder.cases)} regenerated captures prepared: {directory}')


if __name__ == '__main__':
    main()
