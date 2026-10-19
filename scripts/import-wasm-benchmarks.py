#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Adapt retained multi-linker Wasm captures to scorecard arm names.

Inputs remain external and content-addressed, as with ELF captured apps. Each
argument mapping is explicit: unsupported arm/case combinations stay missing.
This imports fixtures and runtime contracts, never old timing measurements.
"""
import argparse
import hashlib
import json
from pathlib import Path


def adapt(source, arms, mappings, metadata):
    if set(mappings) != set(arms):
        raise ValueError('provide one explicit --map for every target arm')
    if set(mappings.values()) - set(source['arms']) - {'-'}:
        raise ValueError('source arm does not exist')
    names = {c['name'] for c in source['cases']}
    if set(metadata) - names:
        raise ValueError('metadata names a case absent from the capture')
    cases = []
    for case in source['cases']:
        case = dict(case)
        case['arguments'] = {target: case['arguments'][origin] for target, origin in mappings.items()
                             if origin in case['arguments']}
        case['metadata'] = {**case.get('metadata', {}), **metadata.get(case['name'], {})}
        cases.append(case)
    return {**source, 'arms': arms, 'cases': cases, 'schema': 'bald.wasm-benchmark-corpus'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--arms', type=Path, required=True, help='target arm dictionary or manifest containing arms')
    p.add_argument('--map', action='append', required=True, metavar='TARGET=SOURCE', help='SOURCE=- explicitly leaves this arm unconfigured')
    p.add_argument('--metadata', type=Path, help='optional object mapping case names to stratum metadata')
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    mappings = {}
    for item in a.map:
        target, separator, source = item.partition('=')
        if not separator or not target or not source or target in mappings:
            p.error('maps must be unique TARGET=SOURCE pairs')
        mappings[target] = source
    source = json.loads(a.source.read_text())
    config = json.loads(a.arms.read_text())
    metadata = json.loads(a.metadata.read_text()) if a.metadata else {}
    result = adapt(source, config.get('arms', config), mappings, metadata)
    fingerprints = dict(result['input_sha256'])
    for path in [a.source, a.arms, Path(__file__), *([a.metadata] if a.metadata else [])]:
        fingerprints[str(path.resolve())] = hashlib.sha256(path.read_bytes()).hexdigest()
    for path, expected in fingerprints.items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected:
            raise ValueError(f'capture input changed: {path}')
    result['input_sha256'] = fingerprints
    with a.output.open('x') as output:
        output.write(json.dumps(result, indent=2)+'\n')
    print(f'{len(result["cases"])} captured cases imported into {a.output}')


if __name__ == '__main__':
    main()
