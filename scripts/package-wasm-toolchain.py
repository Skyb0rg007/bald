#!/usr/bin/env python3
"""Build a relocatable Linux bald package with the selected SDK's WebAssembly LTO backend.

Only LLVM runtime libraries are bundled. The host's C/C++ runtime and LLVM's
non-LLVM shared dependencies remain system dependencies, listed in package.json.
Requires cargo, an LLVM development SDK, ldd and patchelf on the build host.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True).strip()


def dependencies(path):
    # Inspect only the trusted binaries produced by this build / selected SDK.
    result = run('ldd', path)
    if 'not found' in result:
        raise RuntimeError(f'Unresolved runtime dependency in {path}:\n{result}')
    return {m[1]: Path(m[2]) for m in
            re.finditer(r'^\s*(\S+) => (/.+?) \(', result, re.MULTILINE)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='new installation directory')
    parser.add_argument('--llvm-config', default='llvm-config')
    parser.add_argument('--llvm-license', type=Path, help='LLVM distribution license/notices file')
    parser.add_argument('--cxx', help='compiler override for the worker')
    parser.add_argument('--profile', choices=['release', 'ci-test'], default='release')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('this packager currently supports Linux hosts')
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    output = args.output.absolute()
    if output.exists():
        parser.error('--output must not exist; build a new package before replacing an installation')
    for tool in ['cargo', args.llvm_config, 'ldd', 'patchelf']:
        if not shutil.which(tool):
            parser.error(f'required build tool not found: {tool}')
    version = run(args.llvm_config, '--version')
    major = int(version.split('.')[0])
    libdir = Path(run(args.llvm_config, '--libdir'))
    library = libdir / 'libLTO.so'
    if not library.is_file():
        parser.error(f'the selected SDK must supply {library}')
    license_path = args.llvm_license
    if license_path is None:
        license_path = next((p for p in [
            libdir.parent/'share/doc/llvm/LICENSE.TXT',
            libdir.parent/'LICENSE.TXT',
            Path(f'/usr/share/doc/libllvm{major}/copyright'),
        ] if p.is_file()), None)
    if license_path is None or not license_path.is_file():
        parser.error('pass --llvm-license with the selected LLVM distribution license/notices')

    subprocess.run(['cargo', 'build', '--locked', '--profile', args.profile,
                    '-j', str(args.jobs), '-p', 'bald', '-p', 'bald-wasm'], cwd=ROOT, check=True)
    metadata = json.loads(run('cargo', 'metadata', '--no-deps', '--format-version=1',
                              '--manifest-path', ROOT/'Cargo.toml'))
    binaries = Path(metadata['target_directory']) / args.profile
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.bald-wasm-package-', dir=output.parent) as temporary:
        stage = Path(temporary)/'install'
        bindir = stage/'bin'
        backend = stage/'lib/bald/wasm-lto'
        notices = stage/'share/doc/bald'
        for directory in [bindir, backend, notices]:
            directory.mkdir(parents=True)
        for name in ['bald', 'bald-wasm']:
            shutil.copy2(binaries/name, bindir/name)
        (bindir/'wasm-ld').symlink_to('bald-wasm')
        worker = backend/f'bald-lto-worker-{major}'
        command = [sys.executable, str(ROOT/'scripts/build-lto-worker.py'),
                   '--llvm-config', args.llvm_config, '--output', str(worker)]
        if args.cxx:
            command.extend(['--cxx', args.cxx])
        subprocess.run(command, check=True)
        shutil.copy2(library, backend/'libLTO.so')
        runtime = {**dependencies(library), **dependencies(worker)}
        bundled = {name: path for name, path in runtime.items()
                   if name.startswith(('libLLVM', 'libLTO'))}
        for name, path in bundled.items():
            shutil.copy2(path, backend/name)
        for path in backend.iterdir():
            # Relative lookup applies to both the worker and transitive LLVM
            # DSOs, without changing LD_LIBRARY_PATH for the user's process.
            subprocess.run(['patchelf', '--set-rpath', '$ORIGIN', str(path)], check=True)
        manifest = {'version': 1, 'llvm_major': major, 'llvm_version': version,
                    'library': 'libLTO.so', 'worker': worker.name}
        (backend/'backend.json').write_text(json.dumps(manifest, indent=2)+'\n')
        if (ROOT/'LICENSE').is_file():
            shutil.copy2(ROOT/'LICENSE', notices/'LICENSE')
        shutil.copy2(license_path, notices/'LLVM-NOTICES')
        # Debian's copyright files refer to full license texts installed
        # separately. Carry those texts as well when using that notice format.
        for name in set(re.findall(r'/usr/share/common-licenses/([A-Za-z0-9.-]+)',
                                   license_path.read_text())):
            license_text = Path('/usr/share/common-licenses')/name.rstrip('.')
            if not license_text.is_file():
                raise RuntimeError(f'License text referenced by LLVM notices is missing: {license_text}')
            shutil.copy2(license_text, notices/('LLVM-LICENSE-'+license_text.name))
        shutil.copy2(ROOT/'crates/bald-wasm/README.md', notices/'WebAssembly.md')
        # Do not rely on a pre-existing LLVM search path when validating.
        env = {k: v for k, v in os.environ.items()
               if k not in ['LD_LIBRARY_PATH', 'LD_PRELOAD', 'BALD_LTO_WORKER']}
        identity = subprocess.check_output([str(worker), '--version'], env=env, text=True).strip()
        if not identity.startswith(f'bald-lto-worker protocol 1 LLVM {major}.'):
            raise RuntimeError(f'Invalid packaged worker identity: {identity}')
        clang = Path(run(args.llvm_config, '--bindir'))/'clang'
        # Exercise discovery and both LTO modes before publishing the package.
        # The selected SDK is needed to build the fixture, not to run bald.
        for mode in ['full', 'thin']:
            obj = Path(temporary)/f'{mode}.o'
            subprocess.run([str(clang), '--target=wasm32', '-x', 'c', '-c',
                            '-flto='+mode, '-o', str(obj), '-'],
                           input='int result(void) { return 42; }', text=True, check=True)
            executable = Path(temporary)/f'{mode}.wasm'
            subprocess.run([str(bindir/'bald-wasm'), '--no-entry', '--export=result',
                            '--lto-CGO2', str(obj), '-o', str(executable)],
                           env={**env, 'PATH': ''}, check=True)
            if executable.read_bytes()[:8] != b'\0asm\x01\0\0\0':
                raise RuntimeError('Packaged linker did not emit WebAssembly')
        system = {}
        for path in [bindir/'bald', bindir/'bald-wasm', *backend.iterdir()]:
            if path.suffix == '.json':
                continue
            for name, resolved in dependencies(path).items():
                if name.startswith(('libLLVM', 'libLTO')):
                    if resolved.resolve().parent != backend.resolve():
                        raise RuntimeError(f'{path} uses LLVM outside the package: {resolved}')
                else:
                    system[name] = str(resolved)
        package = {
            'version': 1, 'llvm_version': version, 'host': run(args.llvm_config, '--host-target'),
            'build_libc': platform.libc_ver(),
            'profile': args.profile, 'worker': identity,
            'system_dependencies': sorted(system),
            'sha256': {str(p.relative_to(stage)): hashlib.sha256(p.read_bytes()).hexdigest()
                       for p in sorted(stage.rglob('*')) if p.is_file()},
        }
        (stage/'package.json').write_text(json.dumps(package, indent=2)+'\n')
        # A failed build/validation never publishes a partial installation.
        os.rename(stage, output)
    print(f'Installed {output}; LLVM {version}; system dependencies: {", ".join(sorted(system))}')


if __name__ == '__main__':
    main()
