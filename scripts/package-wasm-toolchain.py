#!/usr/bin/env python3
"""Build a relocatable native bald package with the selected SDK's WebAssembly LTO backend.

Only LLVM runtime libraries are bundled. The host's C/C++ runtime and LLVM's
non-LLVM shared dependencies remain system dependencies, listed in package.json.
Requires cargo, an LLVM development SDK and native inspection tools:
ldd/patchelf on Linux, Apple command-line tools on macOS, llvm-readobj on Windows.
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

from wasm_package import dependencies, run, bundle_runtime, llvm_dependency, clean_runtime_environment


ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='new installation directory')
    parser.add_argument('--llvm-config', default='llvm-config')
    parser.add_argument('--llvm-license', type=Path, help='LLVM distribution license/notices file')
    parser.add_argument('--cxx', help='compiler override for the worker')
    parser.add_argument('--worker', type=Path, help='package an already-built matching worker')
    parser.add_argument('--in-process', action=argparse.BooleanOptionalAction, default=None,
                        help='run matching LLVM inside the linker (default for shared SDKs); --no-in-process keeps subprocess isolation')
    parser.add_argument('--binaries-dir', type=Path, help='package prebuilt bald and bald-wasm binaries from this directory')
    parser.add_argument('--clang', help='matching SDK Clang for preflight fixtures (defaults to llvm-config bindir)')
    parser.add_argument('--profile', choices=['release', 'ci-test'], default='release')
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    if args.worker and (args.cxx or not args.worker.is_file()):
        parser.error('--worker requires an existing executable and cannot be combined with --cxx')
    if sys.platform not in ('linux', 'darwin', 'win32'):
        parser.error('supported package hosts are Linux, macOS and Windows')
    suffix = '.exe' if os.name == 'nt' else ''
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    output = args.output.absolute()
    if output.exists():
        parser.error('--output must not exist; build a new package before replacing an installation')
    host_tools = {'linux': ['ldd', 'patchelf'], 'darwin': ['otool', 'install_name_tool', 'codesign'], 'win32': []}[sys.platform]
    for tool in [*(['cargo'] if not args.binaries_dir else []), args.llvm_config, *host_tools]:
        if not shutil.which(tool):
            parser.error(f'required build tool not found: {tool}')
    version = run(args.llvm_config, '--version')
    major = int(version.split('.')[0])
    # Share the selected LLVM runtime. Static SDK archives need not be PIC;
    # do not add another complete LLVM copy just to accelerate metadata reads.
    build_metadata = not args.worker and run(args.llvm_config, '--shared-mode', 'lto', 'all-targets') == 'shared'
    if args.in_process and not build_metadata:
        parser.error('--in-process requires a shared SDK and a freshly built worker')
    args.in_process = build_metadata and args.in_process is not False
    libdir = Path(run(args.llvm_config, '--libdir'))
    sdk_bin = Path(run(args.llvm_config, '--bindir'))
    library_name = {'linux': 'libLTO.so', 'darwin': 'libLTO.dylib', 'win32': 'LTO.dll'}[sys.platform]
    library = (sdk_bin if os.name == 'nt' else libdir)/library_name
    readobj = str(sdk_bin/('llvm-readobj'+suffix)) if (sdk_bin/('llvm-readobj'+suffix)).is_file() else 'llvm-readobj'+suffix
    search = [sdk_bin, libdir]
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

    if args.binaries_dir:
        binaries = args.binaries_dir.resolve()
        for name in ['bald', 'bald-wasm']:
            if not (binaries/(name+suffix)).is_file():
                parser.error(f'missing prebuilt executable: {binaries/(name+suffix)}')
    else:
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
            shutil.copy2(binaries/(name+suffix), bindir/(name+suffix))
        if os.name == 'nt':
            shutil.copy2(bindir/'bald-wasm.exe', bindir/'wasm-ld.exe')
        else:
            (bindir/'wasm-ld').symlink_to('bald-wasm')
        worker = backend/f'bald-lto-worker-{major}{suffix}'
        metadata_name = {'linux': 'libbald-wasm-metadata.so', 'darwin': 'libbald-wasm-metadata.dylib', 'win32': 'bald-wasm-metadata.dll'}[sys.platform]
        if args.worker:
            shutil.copy2(args.worker, worker)
        else:
            command = [sys.executable, str(ROOT/'scripts/build-lto-worker.py'),
                       '--llvm-config', args.llvm_config, '--output', str(worker)]
            if build_metadata:
                command.extend(['--metadata-output', str(backend/metadata_name)])
            if args.in_process:
                command.append('--in-process')
            if args.cxx:
                command.extend(['--cxx', args.cxx])
            subprocess.run(command, check=True)
        shutil.copy2(library, backend/library_name)
        bundle_runtime(library, worker, backend, search, readobj)
        manifest = {'version': 1, 'llvm_major': major, 'llvm_version': version,
                    'library': library_name, 'worker': worker.name,
                    'worker_sha256': hashlib.sha256(worker.read_bytes()).hexdigest()}
        if build_metadata:
            manifest['wasm_metadata'] = metadata_name
        if args.in_process:
            manifest['in_process'] = True
        if not args.worker:
            manifest['io_ranges'] = True
            manifest['ordered_symbols'] = True
            manifest['packed_symbols'] = True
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
        env = clean_runtime_environment()
        identity = subprocess.check_output([str(worker), '--version'], env=env, text=True).strip()
        if not identity.startswith(f'bald-lto-worker protocol 1 LLVM {major}.'):
            raise RuntimeError(f'Invalid packaged worker identity: {identity}')
        clang = args.clang or str(Path(run(args.llvm_config, '--bindir'))/('clang'+suffix))
        # Exercise discovery and both LTO modes before publishing the package.
        # The selected SDK is needed to build the fixture, not to run bald.
        for mode in ['full', 'thin']:
            obj = Path(temporary)/f'{mode}.o'
            subprocess.run([str(clang), '--target=wasm32', '-x', 'c', '-c',
                            '-flto='+mode, '-o', str(obj), '-'],
                           input='int result(void) { return 42; }', text=True, check=True)
            executable = Path(temporary)/f'{mode}.wasm'
            subprocess.run([str(bindir/('bald-wasm'+suffix)), '--no-entry', '--export=result',
                            '--lto-CGO2', str(obj), '-o', str(executable)],
                           env={**env, 'PATH': ''}, check=True)
            if executable.read_bytes()[:8] != b'\0asm\x01\0\0\0':
                raise RuntimeError('Packaged linker did not emit WebAssembly')
        system = {}
        for path in [bindir/('bald'+suffix), bindir/('bald-wasm'+suffix), *backend.iterdir()]:
            if path.suffix == '.json':
                continue
            for name, resolved in dependencies(path, [backend], readobj).items():
                if llvm_dependency(name):
                    if resolved.resolve().parent != backend.resolve():
                        raise RuntimeError(f'{path} uses LLVM outside the package: {resolved}')
                else:
                    system[name] = str(resolved)
        package = {
            'version': 1, 'llvm_version': version, 'host': run(args.llvm_config, '--host-target'),
            'build_libc': None if args.binaries_dir else platform.libc_ver(),
            'build_os': None if args.binaries_dir else platform.platform(),
            'packaging_libc': platform.libc_ver(), 'packaging_os': platform.platform(),
            'compatibility': {'host': sys.platform, 'machine': platform.machine(),
                              'macos_deployment_target': None if args.binaries_dir else os.environ.get('MACOSX_DEPLOYMENT_TARGET')},
            'profile': 'prebuilt' if args.binaries_dir else args.profile, 'worker': identity,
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
