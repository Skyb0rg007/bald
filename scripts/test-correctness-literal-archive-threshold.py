#!/usr/bin/env python3
"""Bounded lazy-archive literal registration gate across the dedup threshold."""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location('inputs', Path(__file__).with_name('test-correctness-positional-inputs.py'))
inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inputs)


def sections(path):
    data = path.read_bytes()
    at = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, at+i*stride) for i in range(count)]
    table = headers[strings]
    names = data[table[4]:table[4]+table[5]]
    return {names[h[0]:].split(b'\0')[0].decode(): data[h[4]:h[4]+h[5]].hex()
            for h in headers if names[h[0]:].split(b'\0')[0] in [b'.chosen', b'.other', b'.data']}


def facts(result):
    return result['status'] == 0, result.get('sections'), result.get('execution')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--allow-mismatches', action='store_true')
    args = parser.parse_args()
    binary = args.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-literal-threshold-') as temporary:
        work = Path(temporary)
        (work/'ld').symlink_to(binary)
        (work/'entry.s').write_bytes(inputs.ENTRY)
        (work/'ref.s').write_text('.data\n.quad foo\n')
        for name in ['entry', 'ref']:
            assert inputs.run(['clang', '-c', name+'.s', '-o', name+'.o'], work)['status'] == 0
        for padding in [127, 128]:
            (work/'member.s').write_text('.section .tag,"a"\n.globl foo\nfoo: .byte 0x11\n.section .debug_pad,""\n.zero '+str(padding*1024*1024)+'\n')
            assert inputs.run(['clang', '-c', 'member.s', '-o', 'member.o'], work)['status'] == 0
            (work/'lib.a').unlink(missing_ok=True)
            assert inputs.run(['ar', 'cr', 'lib.a', 'member.o'], work)['status'] == 0
            census = 2*(work/'member.o').stat().st_size+(work/'ref.o').stat().st_size+(work/'entry.o').stat().st_size
            assert (census >= 256*1024*1024) == (padding == 128)
            for kind in ['literal', 'wildcard-control']:
                names = b'lib.a ref.o' if kind == 'literal' else b'lib.a ref.o lib.a'
                selector = b'"./lib.a"(.tag)' if kind == 'literal' else b'*(.tag)'
                body = b'INPUT('+names+b') SECTIONS { .text 0x400000 : { *(.text) } .chosen 0x500000 : { '+selector+b' } .other 0x501000 : { *(.tag) } }'
                (work/'layout.ld').write_bytes(body)
                key = str(padding)+'-'+kind
                cache = work/('cache-'+key)
                for repeat in range(3):
                    row = dict(padding_mib=padding, kind=kind, repeat=repeat, expanded_object_bytes=census,
                               script_hex=body.hex(), archive_bytes=(work/'lib.a').stat().st_size)
                    observed = []
                    for arm, linker, cache_path in [('reference', '/usr/bin/ld', 'off'), ('fresh', work/'ld', 'off'),
                                                    ('retained', work/'ld', str(cache)), ('warm', work/'ld', str(cache))]:
                        out = work/(('retained-' if arm in ['retained', 'warm'] else arm+'-')+key)
                        options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
                        if arm in ['retained', 'warm']:
                            options += ['--incremental', '--stats']
                        result = inputs.run([linker, *options, 'layout.ld', 'entry.o', '-S', '-e', '_start', '-o', out], work, cache_path)
                        if result['status'] == 0:
                            result['sections'] = sections(out)
                            result['execution'] = subprocess.run([out], timeout=10).returncode
                        row[arm] = result
                        observed.append(facts(result))
                    row['valid'] = observed[0][0] and observed[0][2] == 7
                    row['mismatch'] = any(value != observed[0] for value in observed[1:])
                    row['cache_bytes'] = cache.stat().st_size if cache.exists() else 0
                    rows.append(row)
    report = dict(source=args.source, binary=str(binary), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), rows=rows,
                  pairs=len(rows), mismatches=sum(row['mismatch'] for row in rows),
                  invalid_reference_rows=sum(not row['valid'] for row in rows), missing_cache_rows=sum(not row['cache_bytes'] for row in rows),
                  reference_sha256=hashlib.sha256(Path('/usr/bin/ld').read_bytes()).hexdigest())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(gzip.compress(json.dumps(report, indent=2).encode()+b'\n', mtime=0))
    print(json.dumps({key: value for key, value in report.items() if key != 'rows'}))
    if not args.allow_mismatches:
        assert report['mismatches'] == report['invalid_reference_rows'] == report['missing_cache_rows'] == 0


if __name__ == '__main__':
    main()
