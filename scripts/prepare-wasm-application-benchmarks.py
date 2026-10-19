#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Import native Emscripten final-link captures with real application runtimes.

Consumes bench-wasm-final.py / bench-wasm-partial-size.py reports. The six
native Lua/zlib/nlohmann-json wasm32/64 variants have established application
contracts. No builds, downloads or old timing samples enter the new corpus.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

NATIVE_APPLICATION = re.compile(r'emscripten-(json|lua|zlib)-(32|64)-native$')


def convert(case, arms, sdk, node, checker):
    match = NATIVE_APPLICATION.fullmatch(case['case'])
    if not match:
        raise ValueError('no established runtime contract for '+case['case'])
    application, width = match.groups()
    arguments = list(case['commands']['after']['final'][1:])
    if '-o' not in arguments or arguments.count('-o') != 1:
        raise ValueError('capture must contain exactly one output argument')
    index = arguments.index('-o')
    del arguments[index:index+2]
    if '-r' in arguments or '{combined}' in arguments:
        raise ValueError('capture is not a resolved final link')
    # The selected arm owns driver flavor and worker width. Other flags and
    # library search paths remain exactly those supplied by the compiler.
    if '-flavor' in arguments:
        index = arguments.index('-flavor')
        if arguments[index+1] != 'wasm': raise ValueError('capture is not WebAssembly')
        del arguments[index:index+2]
    arguments = [arg for arg in arguments if arg != '--wasm' and not arg.startswith('--threads=')]
    return {'name': 'app-'+case['case'],
            'arguments': {name: [*[arg for arg in arguments if arg not in arm.get('omit_arguments', [])], '--threads={threads}']
                          for name, arm in arms.items()},
            'checks': [{'command': [sys.executable, str(checker), str(sdk), str(node), '{output}', width, application],
                        'stdout': application+'=ok\n'}],
            'metadata': {'family': 'application', 'language': 'C++' if application == 'json' else 'C',
                         'width': int(width), 'mode': 'native', 'population': 'captured-unclassified'}}



def input_hashes(case):
    if 'input_sha256' in case:
        return dict(case['input_sha256'])
    capture = case.get('capture', {})
    if set(capture) != {'final'}:
        raise ValueError('use a direct capture or a normalized final-link report with input_sha256')
    return {**capture['final']['inputs'], **case.get('library_search_path_sha256', {})}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture-report', type=Path, required=True)
    p.add_argument('--arms', type=Path, required=True)
    p.add_argument('--sdk', type=Path, required=True)
    p.add_argument('--node', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--case', action='append')
    a = p.parse_args()
    source = json.loads(a.capture_report.read_text())
    config = json.loads(a.arms.read_text())
    arms = config.get('arms', config)
    cases = [case for case in source['cases'] if NATIVE_APPLICATION.fullmatch(case['case'])
             and (not a.case or case['case'] in a.case)]
    if not cases or (a.case and {c['case'] for c in cases} != set(a.case)):
        p.error('empty or unsupported application selection')
    checker = Path(__file__).parent/'fixtures/wasm-bench/check-emscripten.py'
    fingerprints = {}
    for case in cases:
        for path, expected in input_hashes(case).items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected:
                raise ValueError('captured input changed: '+path)
            fingerprints[path] = expected
    for path in [a.capture_report, a.arms, Path(__file__), checker, a.node,
                 a.sdk/'upstream/emscripten/emcc.py', a.sdk/'upstream/emscripten/emscripten-version.txt']:
        fingerprints[str(path.resolve())] = hashlib.sha256(path.read_bytes()).hexdigest()
    result = {'schema': 'bald.wasm-benchmark-corpus', 'arms': arms, 'environment': {'LC_ALL': 'C'},
              'scope': 'Captured native Emscripten application final links; exact compiler arguments with explicit per-arm compatibility flags; post-link and Node runtime on copies outside timing; no application compilation in measurement.',
              'input_sha256': fingerprints,
              'cases': [convert(c, arms, a.sdk.resolve(), a.node.absolute(), checker.resolve()) for c in cases]}
    with a.output.open('x') as output:
        output.write(json.dumps(result, indent=2)+'\n')
    print(f'{len(cases)} application variants imported: {a.output}')


if __name__ == '__main__':
    main()
