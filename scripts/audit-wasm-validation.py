#!/usr/bin/env python3
"""Record the boundary between object parsing, linking and Wasm validation.

This is a diagnostic audit, not a requirement that linkers reject all invalid
programs. The directory must be new. Requires Linux, Cargo, Node and supplied linkers.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('malformed', ROOT / 'scripts/test-wasm-malformed.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)


def run(command, env):
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=30, preexec_fn=fixtures.limits)
    return {'command': list(map(str, command)), 'exit': result.returncode,
            'stderr': result.stderr[:4000], 'stdout': result.stdout[:1000]}


def replace_code(data, body):
    at = 8
    while at < len(data):
        start = at
        kind = data[at]
        at += 1
        size = shift = 0
        while True:
            byte = data[at]
            at += 1
            size |= (byte & 127) << shift
            if byte < 128:
                break
            shift += 7
        end = at + size
        if kind == 10:
            return data[:start] + fixtures.section(10, b'\x01' + fixtures.blob(body)) + data[end:]
        at = end
    raise ValueError('missing code section')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--linker', type=Path, required=True)
    parser.add_argument('--reference', type=Path, required=True)
    args = parser.parse_args()
    work = args.directory.resolve()
    work.mkdir()
    probe = work / 'probe'
    (probe / 'src').mkdir(parents=True)
    dependencies = '\n'.join(f'{name} = {{ path = {json.dumps(str(ROOT / path))} }}' for name, path in [
        ('bald-wasm-parse', 'crates/bald-wasm-parse')])
    patches = '\n'.join(f'{name} = {{ path = {json.dumps(str(ROOT / "third-party" / name))} }}'
                        for name in ['wasmparser', 'rayon-core'])
    (probe / 'Cargo.toml').write_text('[package]\nname="bald-validation-boundary-probe"\n'
                                    'version="0.0.0"\nedition="2024"\n[dependencies]\n' + dependencies +
                                    '\n[patch.crates-io]\n' + patches + '\n')
    (probe / 'src/main.rs').write_text('''fn main() {
    let path = std::env::args().nth(1).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    if let Err(error) = bald_wasm_parse::parse::parse(path, &bytes) {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
''')
    env = os.environ.copy()
    env['CARGO_TARGET_DIR'] = str(probe / 'target')
    env['RAYON_NUM_THREADS'] = '2'
    env['LLVM_DISABLE_SYMBOLIZATION'] = '1'
    with (work / 'build.log').open('w') as log:
        subprocess.run(['cargo', 'build', '--manifest-path', str(probe / 'Cargo.toml')],
                       env=env, stdout=log, stderr=log, check=True)
    tools = {'parse': probe / 'target/debug/bald-validation-boundary-probe',
             'bald': args.linker.absolute(), 'lld': args.reference.absolute()}
    report = {'base_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'tools': {name: {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                        for name, path in tools.items()}, 'cases': []}
    version = run([tools['lld'], '--version'], env)
    if version['exit'] or not version['stdout'].strip():
        raise RuntimeError(f'invalid reference linker: {version}')
    report['reference_version'] = version['stdout'].strip()
    for wide in [False, True]:
        cases = [(name, data, 'object-contract') for name, data, reject in fixtures.corpus(wide)
                 if reject is not None and data.startswith(fixtures.MAGIC)]
        valid = next(data for name, data, _ in cases if name == 'valid-object')
        for name, body in [
            ('stack-underflow', b'\x00\x1a\x41\x2a\x0b'),
            ('wrong-result-type', b'\x00\x42\x2a\x0b'),
            ('invalid-local-index', b'\x00\x20\x63\x0b'),
            ('invalid-branch-depth', b'\x00\x0c\x63\x0b'),
            ('unknown-opcode', b'\x00\xff\x0b'),
            ('missing-function-end', b'\x00\x41\x2a'),
        ]:
            cases.append((name, replace_code(valid, body), 'function-semantics'))
        for name, data, category in cases:
            source = work / f'{32 if not wide else 64}-{name}.o'
            source.write_bytes(data)
            row = {'case': name, 'width': 64 if wide else 32, 'category': category,
                   'input_sha256': hashlib.sha256(data).hexdigest(), 'results': {}}
            for label, tool in tools.items():
                output = work / f'{source.stem}-{label}.wasm'
                marker = b'previous output'
                output.write_bytes(marker)
                command = [tool, source] if label == 'parse' else [
                    tool, '-m', 'wasm64' if wide else 'wasm32', '--no-entry',
                    '--no-gc-sections', '--threads=2', source, '-o', output]
                result = run(command, env)
                if name == 'valid-object' and result['exit']:
                    raise RuntimeError(f'{label} rejected valid control: {result}')
                if label != 'lld' and (result['exit'] < 0 or 'panicked at' in result['stderr']):
                    raise RuntimeError(f'{label} crashed on {name}: {result}')
                if label != 'parse':
                    result['preserved_on_failure'] = (output.exists() and output.read_bytes() == marker) if result['exit'] else None
                    if label == 'bald' and result['exit'] and not result['preserved_on_failure']:
                        raise RuntimeError('Bald changed output on failure')
                    if not wide and result['exit'] == 0:
                        check = run(['node', '-e', 'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))', output], env)
                        if check['exit']:
                            raise RuntimeError(f'Node validation probe failed: {check}')
                        result['runtime_valid'] = check['stdout'].strip() == 'true'
                row['results'][label] = result
            report['cases'].append(row)
    (work / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(report["cases"])} cases recorded in {work / "results.json"}')


if __name__ == '__main__':
    main()
