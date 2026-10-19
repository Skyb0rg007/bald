#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Build the pinned, unmodified pulldown-cmark CLI for WASI and compare linkers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

from script_support import sha256_file as digest

VERSION = '0.13.4'
SHA256 = 'e9f068eba8e7071c5f9511831b44f32c740d5adf574e990f946ddb53db2f314e'
URL = f'https://static.crates.io/crates/pulldown-cmark/pulldown-cmark-{VERSION}.crate'
MODES = ['native', 'debug', 'unoptimized', 'full', 'thin']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--linker', type=Path, action='append', required=True)
    p.add_argument('--reference', type=Path, required=True)
    p.add_argument('--wasmtime', type=Path, required=True)
    p.add_argument('--node', type=Path, required=True)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--archive', type=Path, help='use a checksum-verified local crate archive')
    p.add_argument('--mode', action='append', choices=MODES)
    p.add_argument('--offline', action='store_true')
    a = p.parse_args()
    d = a.directory.resolve()
    d.mkdir(parents=True, exist_ok=True)
    archive = a.archive or d/'source.crate'
    if not archive.exists():
        if a.archive: p.error('--archive does not exist')
        urllib.request.urlretrieve(URL, archive)
    if digest(archive) != SHA256:
        raise RuntimeError('source checksum mismatch')
    with tarfile.open(archive) as source:
        source.extractall(d/'source', filter='data')
    source = d/'source'/f'pulldown-cmark-{VERSION}'
    env = dict(os.environ)
    for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'BALD_REAL_LINKER', 'BALD_LTO_ADAPTER'):
        env.pop(key, None)
    env.update(CARGO_BUILD_JOBS='2', RAYON_NUM_THREADS='2')
    report = {'status': 'running', 'source': {'url': URL, 'sha256': SHA256},
              'lock_sha256': digest(source/'Cargo.lock'), 'runs': []}

    def run(command, log, *, input=None, check=True, run_env=env):
        command = list(map(str, command))
        result = subprocess.run(command, cwd=d, env=run_env, input=input,
                                capture_output=True, text=True, timeout=600)
        log.write_text(json.dumps(command)+'\n'+result.stdout+result.stderr)
        if check and result.returncode:
            raise RuntimeError(f'command failed ({result.returncode}): see {log}')
        return result

    for name, command in [('rustc', ['rustc', '-vV']), ('cargo', ['cargo', '--version']),
                          ('reference', [a.reference.absolute(), '--version']),
                          ('node', [a.node.resolve(), '--version']),
                          ('wasmtime', [a.wasmtime.resolve(), '--version'])]:
        report[name] = run(command, d/f'{name}-version.log').stdout.strip()
    node_runner = d/'wasi.cjs'
    node_runner.write_text('''const fs=require('fs');const {WASI}=require('wasi');
const wasi=new WASI({version:'preview1',args:['pulldown-cmark',...process.argv.slice(3)],env:{},returnOnExit:true});
const mod=new WebAssembly.Module(fs.readFileSync(process.argv[2]));
process.exitCode=wasi.start(new WebAssembly.Instance(mod,{wasi_snapshot_preview1:wasi.wasiImport}));
''')
    basic = ('# Hello\n\n**bold** & café\n', '<h1>Hello</h1>\n<p><strong>bold</strong> &amp; café</p>\n')
    workloads = [
        ('basic', [], basic[0], 0, basic[1]),
        ('large', [], basic[0]*4096, 0, basic[1]*4096),
        ('extensions', ['-T', '-S', '-L'], '| a | b |\n|---|---|\n| 1 | 2 |\n\n~~gone~~\n\n- [x] done\n', 0, None),
        ('broken-link', ['-R'], '[missing][absent]\n', 1, None),
    ]
    # Preserve argv[0]: wasm-ld may be a symlink to the generic lld driver.
    variants = [('lld-direct', a.reference.absolute(), False)]
    for i, linker in enumerate(a.linker):
        variants += [(f'{i}-{linker.name}-{kind}', linker.resolve(), partial)
                     for kind, partial in [('direct', False), ('partial', True)]]
    report['expected_runs'] = len(a.mode or MODES)*len(variants)*len(workloads)*2
    report['linkers'] = {name: {'path': str(path), 'sha256': digest(path)} for name, path, _ in variants}
    report_path = d/'acceptance.json'
    report_path.write_text(json.dumps(report, indent=2)+'\n')
    for mode in a.mode or MODES:
        build_env = {**env, 'CARGO_TARGET_DIR': str(d/'target'/mode),
                     'CARGO_PROFILE_RELEASE_OPT_LEVEL': '0' if mode == 'unoptimized' else '2',
                     'CARGO_PROFILE_RELEASE_DEBUG': '2' if mode in ('debug', 'unoptimized') else '0',
                     'CARGO_PROFILE_RELEASE_LTO': mode if mode == 'thin' else 'fat' if mode == 'full' else 'false'}
        reference = {}
        for name, linker, partial in variants:
            work = d/f'{mode}-{name}'
            work.mkdir(exist_ok=True)
            selected = Path(__file__).with_name('wasm-partial-driver.py').resolve() if partial else linker
            command = ['cargo', 'rustc', '--locked', '--manifest-path', source/'Cargo.toml',
                       '--target', 'wasm32-wasip1', '--release', '--bin', 'pulldown-cmark']
            if a.offline: command.append('--offline')
            command += ['--', '-C', f'linker={selected}']
            run(command, work/'build.log', run_env={**build_env, 'BALD_REAL_LINKER': str(linker)})
            wasm = work/'pulldown-cmark.wasm'
            shutil.copy2(d/'target'/mode/'wasm32-wasip1/release/pulldown-cmark.wasm', wasm)
            for case, flags, text, status, expected in workloads:
                for engine, prefix in [('node', [a.node.resolve(), node_runner]),
                                       ('wasmtime', [a.wasmtime.resolve(), 'run'])]:
                    result = run([*prefix, wasm, *flags], work/f'{case}-{engine}.log', input=text, check=False)
                    if result.returncode != status or expected is not None and result.stdout != expected:
                        raise RuntimeError(f'{mode}/{name}/{case}/{engine}: unexpected result')
                    if case == 'extensions' and not all(x in result.stdout for x in ('<table>', '<del>gone</del>', 'type="checkbox"')):
                        raise RuntimeError('extension output missing required markup')
                    if case == 'broken-link' and '1 broken links' not in result.stderr:
                        raise RuntimeError('missing error diagnostic')
                    key = (case, engine)
                    if name == 'lld-direct': reference[key] = result.stdout
                    elif result.stdout != reference[key]: raise RuntimeError(f'{name}: reference output mismatch')
                    report['runs'].append({'mode': mode, 'variant': name, 'case': case, 'engine': engine,
                        'exit_code': result.returncode, 'output_sha256': hashlib.sha256(result.stdout.encode()).hexdigest(),
                        'wasm_sha256': digest(wasm), 'wasm_size': wasm.stat().st_size})
                    report_path.write_text(json.dumps(report, indent=2)+'\n')
            print(f'PASS: pulldown-cmark {mode} {name} (four workloads, Node + Wasmtime)', flush=True)
    if len(report['runs']) != report['expected_runs']: raise RuntimeError('incomplete matrix')
    report['status'] = 'passed'
    report_path.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
