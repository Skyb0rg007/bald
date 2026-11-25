#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["brotli==1.1.0"]
# ///
"""Measure verified application outputs as raw, gzip-9, and Brotli-11 bytes.

Requires the Python Brotli package. Run test-wasm-applications.py first; this
reader checks its completed manifest and file hashes before measuring anything.
It does not relink, strip metadata, or alter the measured modules.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import zlib

import brotli


def measure(acceptance):
    acceptance = Path(acceptance).resolve()
    manifest_bytes = acceptance.read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest.get('status') != 'passed' or not manifest['runs'] or len(manifest['runs']) != manifest['expected_runs']:
        raise ValueError('application acceptance must be complete and passed')
    rows, cache, identities = [], {}, set()
    for run in manifest['runs']:
        identity = (run['case'], run['linker'], run['partial'])
        if identity in identities:
            raise ValueError(f'duplicate application result: {identity}')
        identities.add(identity)
        filename = run['linker'] + ('-partial' if run['partial'] else '-direct') + '.wasm'
        path = acceptance.parent / run['case'] / filename
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != run['wasm_sha256'] or len(data) != run['wasm_bytes']:
            raise ValueError(f'application output changed since acceptance: {path}')
        if not data.startswith(b'\0asm\x01\0\0\0'):
            raise ValueError(f'not a WebAssembly module: {path}')
        if digest not in cache:
            cache[digest] = {
                'raw': len(data),
                'gzip': len(gzip.compress(data, compresslevel=9, mtime=0)),
                'brotli': len(brotli.compress(data, mode=brotli.MODE_GENERIC, quality=11, lgwin=22)),
            }
        rows.append({'case': run['case'], 'linker': run['linker'], 'partial': run['partial'],
                     'sha256': digest, 'bytes': cache[digest]})
    references = {r['case']: r for r in rows if r['linker'] == 'lld' and not r['partial']}
    for row in rows:
        if row['case'] not in references:
            raise ValueError(f'missing LLD reference for {row["case"]}')
        baseline = references[row['case']]['bytes']
        row['delta_vs_lld'] = {kind: size - baseline[kind] for kind, size in row['bytes'].items()}
    return {
        'status': 'passed',
        'acceptance': {'path': str(acceptance), 'sha256': hashlib.sha256(manifest_bytes).hexdigest()},
        'linkers': manifest['linkers'],
        'sources': manifest['sources'],
        'toolchains': {key: manifest[key] for key in ('sdk', 'wasi_compiler', 'node', 'wasmtime') if key in manifest},
        'compression': {'gzip': {'level': 9, 'mtime': 0, 'zlib': zlib.ZLIB_VERSION},
                        'brotli': {'quality': 11, 'lgwin': 22, 'mode': 'generic', 'version': brotli.__version__}},
        'runs': rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('acceptance', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    report = measure(args.acceptance)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print('case / linker / partial: raw, gzip, brotli bytes (delta vs LLD)')
    for row in report['runs']:
        sizes = ', '.join(f'{row["bytes"][k]} ({row["delta_vs_lld"][k]:+})' for k in ('raw', 'gzip', 'brotli'))
        print(f'{row["case"]} / {row["linker"]} / {row["partial"]}: {sizes}')


if __name__ == '__main__':
    main()
