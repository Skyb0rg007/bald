#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Test a Linux package in a fresh filesystem without a host LLVM installation.

Run as root (sudo in CI). Requires unshare, chroot, patchelf, ldd, Clang and Node
on the test host. Only the package, declared runtime libraries, ELF interpreters,
input objects, device nodes and a private proc mount enter the isolated root.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from wasm_package import dependencies, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--node', default='node')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--runtime-lib-dir', type=Path, help='use only system libraries and loaders from this directory (e.g. an older Linux sysroot)')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('requires root for the isolated filesystem; run this test with sudo')
    tools = {name: shutil.which(name) for name in ['unshare', 'chroot', 'patchelf', 'ldd']}
    clang, node = shutil.which(args.clang), shutil.which(args.node)
    if not all(tools.values()) or not clang or not node:
        parser.error('requires unshare, chroot, patchelf, ldd, Clang and Node on the host')
    package = args.package.resolve()
    metadata = json.loads((package/'package.json').read_text())
    for name, digest in metadata['sha256'].items():
        assert hashlib.sha256((package/name).read_bytes()).hexdigest() == digest, name
    manifest = json.loads((package/'lib/bald/wasm-lto/backend.json').read_text())
    backend = package/'lib/bald/wasm-lto'
    worker = backend/manifest['helper']
    runtime = {}
    interpreters = set()
    executables = [package/'bin'/name for name in ['bald', 'bald-wasm', 'bald-wasm-lto']]
    for path in executables:
        needed = dependencies(path)
        runtime.update(needed)
        # Dynamically linked frontends need their ELF interpreters.
        if needed:
            interpreters.add(run('patchelf', '--print-interpreter', path))
    for path in [worker, backend/manifest['library']]:
        runtime.update(dependencies(path))
    runtime = {name: path for name, path in runtime.items()
               if not name.startswith(('libLLVM', 'libLTO'))}
    assert set(runtime) == set(metadata['system_dependencies']), 'runtime dependency manifest is stale'
    interpreters = sorted(interpreters)
    def runtime_file(name, fallback):
        if args.runtime_lib_dir is None:
            return Path(fallback)
        directory = args.runtime_lib_dir.resolve()
        path = (directory/name).resolve()
        assert path.is_relative_to(directory) and path.is_file(), f'missing or external runtime library: {name}'
        return path
    runtime = {name: runtime_file(name, path) for name, path in runtime.items()}
    loaders = {name: runtime_file(Path(name).name, name) for name in interpreters}
    checks = []
    with tempfile.TemporaryDirectory(prefix='bald-no-host-llvm-') as temporary:
        build = Path(temporary)
        root = build/'root'
        installed = root/'opt/bald'
        shutil.copytree(package, installed, symlinks=True)
        for name in ['lib', 'proc', 'dev', 'tmp', 'work', 'empty']:
            (root/name).mkdir(exist_ok=True)
        (root/'tmp').chmod(0o1777)
        for name, path in runtime.items():
            shutil.copy2(path, root/'lib'/name)
        for interpreter in interpreters:
            assert interpreter.startswith('/'), interpreter
            destination = root/interpreter.lstrip('/')
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(loaders[interpreter], destination)
        for name, minor in [('null', 3), ('zero', 5), ('random', 8), ('urandom', 9)]:
            os.mknod(root/'dev'/name, stat.S_IFCHR | 0o666, os.makedev(1, minor))
        # No compiler, shell, loader cache, host /usr or host /proc is copied.
        assert not (root/'usr').exists() and not (root/'etc').exists()
        assert not any(p.name.startswith(('libLLVM', 'libLTO')) for p in (root/'lib').iterdir())
        prefix = [tools['unshare'], '--mount', '--pid', '--fork',
                  '--mount-proc='+str(root/'proc'), tools['chroot'], str(root)]
        env = {'PATH': '/empty', 'BALD_THREADS': '2', 'LC_ALL': 'C', 'TMPDIR': '/tmp'}

        def link(name, inputs, flags, output='/work/result.wasm', ok=True):
            command = [*prefix, '/opt/bald/bin/'+name,
                       *(['-flavor', 'wasm'] if name == 'bald' else []), *flags, *inputs, '-o', output]
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            if ok:
                assert result.returncode == 0, f'{command}\n{result.stderr}'
                checks.append({'linker': name, 'inputs': inputs, 'flags': flags})
            else:
                assert result.returncode != 0, 'expected failure when packaged LLVM is unavailable'
            return result

        node_options = run(node, '--v8-options')

        def execute(output, wide):
            flags = ['--experimental-wasm-memory64'] if wide and '--experimental-wasm-memory64' in node_options else []
            subprocess.run([node, *flags, '-e',
                            "const e=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))).exports; if(e.result()!==42) process.exit(1);",
                            str(root/output.lstrip('/'))], check=True)

        native_inputs = {}
        for wide in [False, True]:
            emulation = ['-mwasm64'] if wide else []
            target = '--target='+('wasm64' if wide else 'wasm32')
            subprocess.run([clang, target, '-O2', '-x', 'c', '-c', '-',
                            '-o', str(root/'work'/f'native-{wide}.o')],
                           input='int result(void){return 42;}', text=True, check=True)
            for mode in ['full', 'thin']:
                objects = []
                for name, source, lto in [
                    ('helper', 'int helper(int x){return x*2;} int unused(void){return 99;}', True),
                    ('caller', 'extern int helper(int); int result(void){return helper(21);}', False),
                ]:
                    # The compiler runs on the host; only its output enters the root.
                    obj = root/'work'/f'{name}-{mode}-{wide}.o'
                    subprocess.run([clang, target, '-O2', '-x', 'c', '-c', '-', '-o', str(obj),
                                    *(['-flto='+mode] if lto else [])], input=source, text=True, check=True)
                    objects.append('/work/'+obj.name)
                for name in ['bald-wasm', 'bald']:
                    base = [*emulation, '--no-entry', '--export=result']
                    for controls in [[], ['--lto-CGO3', '--lto-partitions=2', '--save-temps'],
                                     ['--lto-backend=/opt/bald/lib/bald/wasm-lto']]:
                        link(name, objects, base+controls)
                        execute('/work/result.wasm', wide)
                    if mode == 'thin':
                        for _ in range(2):
                            link(name, objects, base+['--thinlto-cache-dir=/work/cache',
                                 '--thinlto-cache-policy=prune_interval=0s:cache_size_files=8',
                                 '--thinlto-emit-index-files', '--thinlto-emit-imports-files'])
                            execute('/work/result.wasm', wide)
                            assert list((root/'work/cache').rglob('llvmcache-*')), 'ThinLTO cache stayed empty'
                        assert (root/(objects[0].lstrip('/')+'.thinlto.bc')).is_file()
                        assert (root/(objects[0].lstrip('/')+'.imports')).is_file()
                    partial = f'/work/partial-{name}-{mode}-{wide}.o'
                    link(name, objects, [*emulation, '-r', '--lto-CGO2'], partial)
                    native_inputs[name, mode, wide] = partial

        # Prove the dynamic loader cannot fill a missing packaged LLVM DSO from
        # the host's installed LLVM. Each link starts a fresh process.
        removed = []
        for path in (installed/'lib/bald/wasm-lto').glob('libLLVM*'):
            saved = build/path.name
            path.rename(saved)
            removed.append((path, saved))
        if removed:
            for name in ['bald-wasm', 'bald']:
                protected = root/'work/missing-runtime.wasm'
                protected.write_bytes(b'previous output')
                result = link(name, objects, ['-mwasm64', '--no-entry', '--export=result'],
                              '/work/missing-runtime.wasm', ok=False)
                assert 'libLLVM' in result.stderr, result.stderr
                assert protected.read_bytes() == b'previous output'
            for path, saved in removed:
                saved.rename(path)
        # Removing the entire backend makes LTO fail even though the host still
        # has LLVM. Native and previously optimized partial objects keep linking.
        shutil.rmtree(installed/'lib/bald/wasm-lto')
        for name in ['bald-wasm', 'bald']:
            for wide in [False, True]:
                emulation = ['-mwasm64'] if wide else []
                link(name, [f'/work/native-{wide}.o'], [*emulation, '--no-entry', '--export=result'])
                execute('/work/result.wasm', wide)
                for mode in ['full', 'thin']:
                    partial = native_inputs[name, mode, wide]
                    link(name, [partial], [*emulation, '--no-entry', '--export=result'])
                    execute('/work/result.wasm', wide)
            protected = root/'work/protected.wasm'
            protected.write_bytes(b'previous output')
            result = link(name, objects, ['-mwasm64', '--no-entry', '--export=result'], '/work/protected.wasm', ok=False)
            assert 'bitcode' in result.stderr and 'libLTO' in result.stderr, result.stderr
            assert protected.read_bytes() == b'previous output'
    report = {'llvm_version': metadata['llvm_version'], 'host': metadata['host'],
              'runtime_library_directory': str(args.runtime_lib_dir) if args.runtime_lib_dir else None,
              'runtime_sha256': {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in {**runtime, **loaders}.items()},
              'package_manifest_sha256': hashlib.sha256((package/'package.json').read_bytes()).hexdigest(),
              'isolation': 'fresh root; private mount and PID namespaces; private proc; no host /usr or LLVM',
              'system_dependencies': sorted(runtime), 'elf_interpreters': interpreters,
              'successful_links': len(checks), 'checks': checks,
              'missing_llvm_dso_checked': bool(removed),
              'negative_control': 'both entry points reject bitcode after removing the packaged backend; previous output preserved'}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2)+'\n')
    print(f'{len(checks)} isolated links passed; no host LLVM available; negative controls passed.')


if __name__ == '__main__':
    main()
