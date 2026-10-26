#!/usr/bin/env python3
"""Discovery matrix for GNU numeric boundaries; records mismatches without repairing them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from reference_lld import reference_lld


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=30,
                          env=dict(os.environ, BALD_CACHE='0'))


def decode(path):
    data = path.read_bytes()
    table = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, table + i * stride) for i in range(count)]
    symbols = next(row for row in rows if row[1] == 2)
    names = rows[symbols[6]]
    strings = data[names[4]:names[4] + names[5]]
    for at in range(symbols[4], symbols[4] + symbols[5], symbols[9]):
        name, _, _, section, value, _ = struct.unpack_from('<IBBHQQ', data, at)
        if strings[name:].split(b'\0', 1)[0] == b'x':
            # The script also emits QUAD(x), so verify actual output data.
            name_row = rows[struct.unpack_from('<H', data, 62)[0]]
            section_names = data[name_row[4]:name_row[4] + name_row[5]]
            payload = next(r for r in rows if section_names[r[0]:].split(b'\0', 1)[0] == b'.payload')
            emitted = struct.unpack_from('<Q', data, payload[4])[0]
            assert value == emitted, (value, emitted)
            return {'x': value, 'symbol_section': section, 'quad': emitted}
    raise AssertionError('missing x')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--source', required=True, help='commit used to build the candidate')
    args = parser.parse_args()
    bald = args.bald.resolve()
    refs = {'gnu': shutil.which('ld'), 'lld': reference_lld('ld.lld')}
    cases = {
        'alpha-hex': ['ffh', 'FFH', 'abh', 'abcdh', 'Ah', 'fH', 'ffx', 'FFX'],
        'overflow': ['18446744073709551616', '18446744073709551617',
                     '0x10000000000000000', '0XFFFFFFFFFFFFFFFFF',
                     '02000000000000000000000', '$10000000000000000',
                     '10000000000000000h', '18446744073709551616K',
                     '0x10000000000000000M'],
        'octal-prefix': ['08', '09', '018', '0199', '0789', '0081', '018K', '078M'],
        'bare-radix': ['0x', '0X', '0x + 1', '0X * 2'],
        'control': ['0', '7', '010', '077', '0x0', '0X1', '18446744073709551615',
                    '0xffffffffffffffff', '01777777777777777777777', '2K', '3M',
                    '$ff', '17o', '10b', '0xg', '09foo'],
    }
    records = []
    with tempfile.TemporaryDirectory(prefix='bald-numeric-discovery-') as temp:
        root = Path(temp)
        (root/'input.s').write_text('.globl _start\n_start:\n mov $60,%eax\n mov $7,%edi\n syscall\n')
        assembled = run(['as', root/'input.s', '-o', root/'input.o'])
        assert assembled.returncode == 0, assembled.stderr
        for family, expressions in cases.items():
            for expression in expressions:
                script = f'x = {expression}; SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} . = ALIGN(0x1000); .payload : {{ QUAD(x) }} }}\n'
                (root/'script.ld').write_text(script)
                for dialect, reference in refs.items():
                    row = {'family': family, 'expression': expression, 'dialect': dialect, 'script': script}
                    for label, command in [('reference', [reference]), ('candidate', [bald] + (['-flavor', 'ld.lld'] if dialect == 'lld' else []))]:
                        out = root/'output'
                        out.unlink(missing_ok=True)
                        result = run(command + ['-T', root/'script.ld', root/'input.o', '-o', out])
                        details = {'returncode': result.returncode, 'stderr': result.stderr.decode(errors='replace'), 'output_exists': out.exists()}
                        if result.returncode == 0:
                            details.update(decode(out))
                            details['native_exit'] = run([out]).returncode
                            assert details['native_exit'] == 7, details
                        else:
                            assert not out.exists(), details
                        row[label] = details
                    row['mismatch'] = tuple(row['reference'].get(k) for k in ('returncode', 'x', 'quad')) != tuple(row['candidate'].get(k) for k in ('returncode', 'x', 'quad'))
                    records.append(row)
    report = {'source': run(['git', 'rev-parse', args.source]).stdout.decode().strip(),
              'candidate': str(bald), 'candidate_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(),
              'build': 'cargo build --profile ci-test -p bald --no-default-features',
              'reference_sha256': {k: hashlib.sha256(Path(v).read_bytes()).hexdigest() for k, v in refs.items()},
              'versions': {k: run([v, '--version']).stdout.decode().splitlines()[0] for k, v in refs.items()},
              'cases': records}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': len(records), 'mismatches': sum(r['mismatch'] for r in records),
                      'by_family': {f: sum(r['mismatch'] for r in records if r['family'] == f) for f in cases}}))


if __name__ == '__main__':
    main()
