#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Compare the vendored wasmparser with its checksummed upstream release.

Builds an isolated oracle plus the checked-in differential driver. No production
features/dependencies are changed. --try-op also enables upstream's per-operator
rollback-state assertions in a debug build. Requires Cargo and Python 3.12+.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

VERSION = '0.258.0'
CHECKSUM = 'd9a61719f93a87b16d325921e251800c4833f8fab50fa21c7de73aed50086313'
ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--modules', type=int, default=2000)
    parser.add_argument('--try-op', action='store_true')
    parser.add_argument('--input', action='append', type=Path, default=[])
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    if args.modules < 1:
        parser.error('--modules must be positive')
    directory = args.directory.resolve()
    directory.mkdir()
    cargo_home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    cached = list((cargo_home / 'registry/cache').glob(f'*/wasmparser-{VERSION}.crate'))
    if cached:
        archive = cached[0].read_bytes()
    elif args.offline:
        parser.error('upstream crate archive is not cached')
    else:
        with urllib.request.urlopen(
            f'https://static.crates.io/crates/wasmparser/wasmparser-{VERSION}.crate',
            timeout=60,
        ) as response:
            archive = response.read()
    if hashlib.sha256(archive).hexdigest() != CHECKSUM:
        raise ValueError('upstream archive checksum mismatch')
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
        tar.extractall(directory, filter='data')
    upstream = directory / f'wasmparser-{VERSION}'
    manifest = upstream / 'Cargo.toml'
    manifest.write_text(manifest.read_text().replace(
        'name = "wasmparser"', 'name = "wasmparser-upstream"', 1))
    fixtures = ROOT / 'scripts/fixtures/wasmparser-fork'
    (directory / 'src').mkdir()
    shutil.copy2(fixtures / 'main.rs', directory / 'src/main.rs')
    shutil.copy2(fixtures / 'Cargo.lock', directory / 'Cargo.lock')
    fork = ROOT / 'third-party/wasmparser'
    (directory / 'Cargo.toml').write_text(f'''[package]
name = "bald-wasmparser-differential"
version = "0.0.0"
edition = "2024"

[features]
try-op = ["fork/try-op", "upstream/try-op"]

[dependencies]
fork = {{ package = "wasmparser", path = {json.dumps(str(fork))} }}
upstream = {{ package = "wasmparser-upstream", path = {json.dumps(str(upstream))} }}
wasm-smith = "=0.258.0"
arbitrary = "1.4.2"
wat = "=1.258.0"
''')
    env = os.environ.copy()
    env['CARGO_TARGET_DIR'] = str(directory / 'target')
    for name in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER'):
        env.pop(name, None)
    if args.try_op:
        env['RUSTFLAGS'] = '--cfg=debug_check_try_op'
    command = ['cargo', 'run', '--locked', '--manifest-path', str(directory / 'Cargo.toml')]
    command += ['--features', 'try-op'] if args.try_op else ['--release']
    if args.offline:
        command.append('--offline')
    command += ['--', str(args.modules), *[str(p.resolve()) for p in args.input]]
    with (directory / 'build.log').open('w') as log:
        result = subprocess.run(command, cwd=directory, env=env, text=True,
                                stdout=subprocess.PIPE, stderr=log)
    print(result.stdout, end='')
    report = {'upstream_version': VERSION, 'upstream_archive_sha256': CHECKSUM,
              'command': command, 'try_op': args.try_op, 'exit_code': result.returncode,
              'summary': result.stdout.strip(), 'fork_source_sha256': {
                  str(p.relative_to(fork)): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in sorted((fork / 'src').rglob('*.rs'))}}
    (directory / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    if result.returncode:
        raise SystemExit(f'differential check failed; see {directory / "build.log"}')


if __name__ == '__main__':
    main()
