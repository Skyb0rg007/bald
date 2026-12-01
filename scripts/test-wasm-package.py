#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise a native WebAssembly package after relocation without LLVM on PATH."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys
from wasm_package import clean_runtime_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--node', default='node')
    args = parser.parse_args()
    suffix = '.exe' if os.name == 'nt' else ''
    clang = shutil.which(args.clang)
    node = shutil.which(args.node)
    assert clang and node, 'requires Clang and Node for fixture construction/validation'
    metadata = json.loads((args.package/'package.json').read_text())
    for name, digest in metadata['sha256'].items():
        assert hashlib.sha256((args.package/name).read_bytes()).hexdigest() == digest, name
    env = clean_runtime_environment()
    with tempfile.TemporaryDirectory(prefix='bald-package-test-') as temporary:
        root = Path(temporary)
        original = root/'original'
        shutil.copytree(args.package, original)
        relocated = root/'relocated toolchain'
        original.rename(relocated)
        backend = relocated/'lib/bald/wasm-lto'
        manifest = backend/'backend.json'
        definition = json.loads(manifest.read_text())
        worker = backend/definition['helper']
        empty = root/'empty-path'
        empty.mkdir()
        env['PATH'] = str(empty)
        node_options = subprocess.check_output([node, '--v8-options'], text=True)
        for wide in [False, True]:
            emulation = ['-mwasm64'] if wide else []
            flags = ['--experimental-wasm-memory64'] if wide and '--experimental-wasm-memory64' in node_options else []
            for mode in ['full', 'thin']:
                source = root/'source.c'
                source.write_text('int helper(int x) { return x*2; } int unused(void) { return 99; }')
                obj = root/'ir.o'
                subprocess.run([clang, '--target='+('wasm64' if wide else 'wasm32'),
                                '-O2', '-flto='+mode, '-c', str(source), '-o', str(obj)], check=True)
                source.write_text('extern int helper(int); int result(void) { return helper(21); }')
                native = root/'native.o'
                subprocess.run([clang, '--target='+('wasm64' if wide else 'wasm32'),
                                '-c', str(source), '-o', str(native)], check=True)
                for name in ['bald-wasm', 'bald']:
                    binary = relocated/'bin'/(name+suffix)
                    command = [str(binary), *(['-flavor', 'wasm'] if name == 'bald' else []),
                               *emulation, '--no-entry', '--export=result', str(obj), str(native)]
                    # Ordinary LTO, advanced LTO, and explicit backend selection
                    # all use the same packaged reader/compiler pair.
                    for controls in [[], ['--lto-CGO3', '--lto-partitions=2', '--save-temps'],
                                     ['--lto-backend='+str(backend)]]:
                        out = root/'result.wasm'
                        result = subprocess.run([*command, *controls, '-o', str(out)],
                                                env={**env, **({'LD_DEBUG':'libs'} if sys.platform=='linux' else {'DYLD_PRINT_LIBRARIES':'1'} if sys.platform=='darwin' else {})},
                                                text=True, capture_output=True)
                        assert result.returncode == 0, result.stderr
                        if sys.platform == 'linux':
                            initialized = [line for line in result.stderr.splitlines() if 'calling init:' in line]
                            llvm = [line for line in initialized if '/libLLVM' in line or '/libLTO' in line]
                            assert llvm, 'loader trace must show the LTO backend'
                            assert all(str(relocated) in line for line in llvm), llvm
                        elif sys.platform == 'darwin':
                            llvm = [line for line in result.stderr.splitlines() if '/libLLVM' in line or '/libLTO' in line]
                            assert llvm and all(str(relocated) in line for line in llvm), llvm
                        subprocess.run([node, *flags, '-e',
                            "const fs=require('fs'); const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports; if(e.result()!==42) process.exit(1);",
                            str(out)], check=True)
                # Verify a partial output can be consumed without LTO components.
                partial = root/'partial.o'
                subprocess.run([str(relocated/'bin'/('bald-wasm'+suffix)), *emulation, '-r', '--lto-CGO2',
                                str(obj), str(native), '-o', str(partial)], env=env, check=True)
                saved = worker.with_suffix('.saved')
                worker.rename(saved)
                try:
                    subprocess.run([str(relocated/'bin'/('bald-wasm'+suffix)), *emulation, '--no-entry', '--export=result',
                                    str(partial), '-o', str(root/'partial.wasm')], env=env, check=True)
                finally:
                    saved.rename(worker)

        # This check also covers hosts without a loader trace: removing the
        # selected runtime must fail despite the original SDK remaining installed.
        library = backend/definition['library']
        saved_library = library.with_name(library.name+'.disabled')
        library.rename(saved_library)
        try:
            protected = root/'missing-library.wasm'
            protected.write_bytes(b'previous output')
            failed = subprocess.run([str(relocated/'bin'/('bald-wasm'+suffix)), *emulation, '--no-entry',
                                     str(obj), '-o', str(protected)], env=env, text=True, capture_output=True)
            assert failed.returncode != 0, failed.stderr
            assert protected.read_bytes() == b'previous output'
        finally:
            saved_library.rename(library)

        # A broken installed backend must fail, not silently use a host SDK.
        binary = relocated/'bin'/('bald-wasm'+suffix)
        out = root/'protected.wasm'
        original_manifest = manifest.read_bytes()
        command = [str(binary), *emulation, '--no-entry', str(obj), '-o', str(out)]
        original_worker = worker.read_bytes()
        try:
            worker.write_bytes(original_worker+b'changed')
            out.write_bytes(b'previous output')
            result = subprocess.run(command, env=env, text=True, capture_output=True)
            assert result.returncode != 0 and 'SHA256 mismatch' in result.stderr, result.stderr
            assert out.read_bytes() == b'previous output'
        finally:
            worker.write_bytes(original_worker)
        try:
            manifest.write_text(json.dumps({k: v for k, v in definition.items() if k != 'helper_sha256'}))
            result = subprocess.run(command, env=env, text=True, capture_output=True)
            assert result.returncode != 0 and 'missing or invalid adapter SHA256' in result.stderr, result.stderr
            assert out.read_bytes() == b'previous output'
        finally:
            manifest.write_bytes(original_manifest)
        malformed = [({'llvm_major': 99}, 'expects LLVM 99'),
                     ({'helper': 'missing-helper'}, 'helper not found'),
                     ({'library': '../outside.so'}, 'relative path'),
                     ({'helper_sha256': '0'*64}, 'SHA256 mismatch'),
                     ({'helper_sha256': 'invalid'}, 'invalid adapter SHA256'),
                     ({'helper_sha256': 42}, 'invalid adapter SHA256')]
        for changes, expected in malformed:
            manifest.write_text(json.dumps({**definition, **changes}))
            out.write_bytes(b'previous output')
            result = subprocess.run([str(binary), *emulation, '--no-entry', str(obj), '-o', str(out)],
                                    env=env, text=True, capture_output=True)
            assert result.returncode != 0 and expected in result.stderr, result.stderr
            assert out.read_bytes() == b'previous output'
        manifest.write_bytes(original_manifest)
        outside = root/('standalone'+suffix)
        shutil.copy2(binary, outside)
        subprocess.run([str(outside), *emulation, '--no-entry', '--export=result',
                        '--lto-backend='+str(backend), str(obj), str(native),
                        '-o', str(root/'explicit.wasm')], env=env, check=True)
        manifest.write_text(json.dumps({**definition, 'helper': 'missing-helper'}))
        try:
            subprocess.run([str(binary), *emulation, '--no-entry', '--export=result',
                            '--lto-library='+str(backend/definition['library']),
                            '--lto-adapter='+str(worker), str(obj), str(native),
                            '-o', str(root/'override.wasm')], env=env, check=True)
        finally:
            manifest.write_bytes(original_manifest)
        # The compiler driver can select bald directly using its normal linker
        # option. Neither the worker nor libLTO needs to appear in user flags.
        driver_output = root/'driver.wasm'
        driver = subprocess.run([clang, '--target=wasm32', '-nostdlib', '-flto=thin',
                        '-fuse-ld='+str(relocated/'bin'/('wasm-ld'+suffix)), '-x', 'c', '-',
                        '-Werror=unused-command-line-argument',
                        '-Wl,--no-entry,--export=result,--lto-CGO3,--verbose', '-o', str(driver_output)],
                       input='int result(void) { return 42; }', text=True, env=env, capture_output=True)
        assert driver.returncode == 0, driver.stderr
        assert 'bald-wasm: using LTO backend' in driver.stderr, driver.stderr
        subprocess.run([node, '-e',
                        "const e=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1]))).exports; if(e.result()!==42) process.exit(1);",
                        str(driver_output)], check=True)
        # Explicit low-level selection can override an installed backend. A bad
        # override must fail rather than fall back to the valid installation.
        for override in ['--lto-library='+str(root/'missing.so'),
                         '--lto-adapter='+str(root/'missing-worker'),
                         '--lto-backend='+str(root/'missing-backend')]:
            result = subprocess.run([str(binary), *emulation, '--no-entry', override, str(obj), '-o', str(out)],
                                    env=env, text=True, capture_output=True)
            assert result.returncode != 0, override
            assert out.read_bytes() == b'previous output'
        result = subprocess.run([str(binary), *emulation, '--no-entry', '--lto-backend='+str(backend),
                                 '--lto-adapter='+str(worker), str(obj), '-o', str(out)],
                                env=env, text=True, capture_output=True)
        assert result.returncode != 0 and 'cannot be combined' in result.stderr, result.stderr
        # Packaging over an installation must fail before building or changing
        # any installed files.
        previous = (relocated/'package.json').read_bytes()
        result = subprocess.run([os.sys.executable,
                                 str(Path(__file__).with_name('package-wasm-toolchain.py')),
                                 '--output', str(relocated)], text=True, capture_output=True)
        assert result.returncode != 0 and 'must not exist' in result.stderr, result.stderr
        assert (relocated/'package.json').read_bytes() == previous
        print('Package hashes, relocation, packaged LLVM loading, wasm32/memory64 full/ThinLTO,')
        print('both entry points, partial output, strict selection and output preservation passed.')


if __name__ == '__main__':
    main()
