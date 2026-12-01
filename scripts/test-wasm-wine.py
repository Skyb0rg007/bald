#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run Windows bald-wasm under Wine; use host Clang and Node as fixture tools.

This tests Windows execution and DLL loading, not a native Windows SDK build.
Use an isolated, initialized WINEPREFIX and a matching Windows LTO.dll.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--linker', type=Path, required=True)
    p.add_argument('--prefix', type=Path, required=True)
    backend = p.add_mutually_exclusive_group(required=True)
    backend.add_argument('--lto-library', type=Path)
    backend.add_argument('--backend', type=Path, help='packaged Windows backend directory, including its shared helper')
    p.add_argument('--clang', required=True)
    p.add_argument('--ar', required=True)
    p.add_argument('--node', default='node')
    p.add_argument('--report', type=Path, required=True)
    a = p.parse_args()
    wine = shutil.which('wine')
    assert wine, 'Wine is required'
    env = {**os.environ, 'WINEPREFIX': str(a.prefix.resolve()), 'WINEDEBUG': '-all', 'BALD_THREADS': '2'}
    env.pop('BALD_LTO_ADAPTER', None)
    env.pop('TMPDIR', None)  # Wine 9.0 aborts at start-up when it is set.
    # Wine's standard Z: mapping exposes the host filesystem. Query winepath
    # rather than assuming a drive mapping in the supplied prefix.
    def windows(path):
        return subprocess.check_output(['winepath', '-w', str(Path(path).resolve())], env=env, text=True).strip()
    def run(command, **kwargs):
        return subprocess.run(list(map(str, command)), env=env, check=True, **kwargs)
    definition = json.loads((a.backend/'backend.json').read_text()) if a.backend else None
    input_library = a.backend/definition['library'] if a.backend else a.lto_library
    report = {'backend': 'packaged shared helper' if a.backend else 'libLTO', 'scope': 'Windows executable under Wine; host-generated objects and host Node',
              'wine': subprocess.check_output([wine, '--version'], text=True).strip(),
              'clang': subprocess.check_output([a.clang, '--version'], text=True).strip(),
              'linker_sha256': hashlib.sha256(a.linker.read_bytes()).hexdigest(),
              'library_sha256': hashlib.sha256(input_library.read_bytes()).hexdigest(), 'cases': []}
    if a.backend:
        worker = a.backend/definition['helper']
        report['helper_sha256'] = hashlib.sha256(worker.read_bytes()).hexdigest()
        report['helper_llvm_version'] = definition['llvm_version']
    a.report.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bald wine acceptance ') as temporary:
        root = Path(temporary)
        original = root/'original'; original.mkdir()
        bindir = original/'bin'; bindir.mkdir()
        shutil.copy2(a.linker, bindir/a.linker.name)
        backend_dir = original/'lib/bald/wasm-lto'
        if a.backend:
            shutil.copytree(a.backend, backend_dir)
        else:
            backend_dir.mkdir(parents=True)
            shutil.copy2(a.lto_library, backend_dir/'LTO.dll')
        relocated = root/'relocated toolchain'; original.rename(relocated)
        binary = relocated/'bin'/a.linker.name
        backend_dir = relocated/'lib/bald/wasm-lto'
        library = backend_dir/(definition['library'] if definition else 'LTO.dll')
        base = [wine, str(binary), *(['-flavor', 'wasm'] if a.linker.stem == 'bald' else [])]
        controls = ['--lto-CGO3', '--thinlto-jobs=2', '--verbose'] if a.backend else ['--lto-library='+windows(library)]
        def link(arguments, expect_backend=False):
            result = run([*base, *controls, *arguments], capture_output=True, text=True)
            if a.backend and expect_backend:
                assert 'bald-wasm: using LTO backend' in result.stderr, result.stderr
            return result
        node_options = subprocess.check_output([a.node, '--v8-options'], text=True)
        for width in (32, 64):
            target = '--target=wasm'+str(width)
            node_flags = ['--experimental-wasm-memory64'] if width == 64 and '--experimental-wasm-memory64' in node_options else []
            for mode in ('native', 'full', 'thin'):
                flags = [] if mode == 'native' else ['-flto='+mode]
                source = root/'source.c'
                helper = root/'helper.o'; main_obj = root/'main.o'
                source.write_text('int helper(int x){return x*2;} int dead(void){return 99;}')
                run([a.clang, target, '-O2', *flags, '-c', source, '-o', helper])
                source.write_text('extern int helper(int); int result(void){return helper(21);}')
                run([a.clang, target, '-O2', '-c', source, '-o', main_obj])
                archive = root/'library.a'
                archive.unlink(missing_ok=True)
                run([a.ar, 'rcs', archive, helper])
                for form in ('direct', 'archive', 'partial'):
                    inputs = [windows(main_obj), windows(archive if form == 'archive' else helper)]
                    if form == 'partial':
                        partial = root/'partial.o'
                        link(['-r', *inputs, '-o', windows(partial)], mode != 'native')
                        inputs = [windows(partial)]
                    out = root/'result.wasm'
                    link(['--no-entry', '--export=result', *inputs, '-o', windows(out)], mode != 'native' and form != 'partial')
                    run([a.node, *node_flags, '-e', 'const e=new WebAssembly.Instance(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).exports;if(e.result()!==42)process.exit(1)', out])
                    report['cases'].append({'width': width, 'mode': mode, 'form': form,
                                            'sha256': hashlib.sha256(out.read_bytes()).hexdigest(), 'result': 42})
                    print(f'PASS: Wine wasm{width} {mode} {form}', flush=True)
        out.write_bytes(b'previous output')
        if a.backend:
            worker = backend_dir/definition['helper']
            saved_worker = worker.with_suffix('.disabled'); worker.rename(saved_worker)
            failure = subprocess.run([*base, *controls, '--no-entry', windows(helper), '-o', windows(out)], env=env, capture_output=True)
            assert failure.returncode != 0 and out.read_bytes() == b'previous output'
            saved_worker.rename(worker)
            report['missing_worker_preserves_output'] = True
        saved = library.with_suffix('.disabled'); library.rename(saved)
        failure = subprocess.run([*base, *controls, '--no-entry', windows(helper), '-o', windows(out)], env=env, capture_output=True)
        assert failure.returncode != 0 and out.read_bytes() == b'previous output'
        report['missing_library_preserves_output'] = True
        a.report.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
