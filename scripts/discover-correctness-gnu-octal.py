#!/usr/bin/env python3
"""Retain complete-link GNU octal-prefix discrepancies and LLD controls."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def run(args):
    return subprocess.run(list(map(str, args)), capture_output=True, timeout=60)


def chosen(path):
    data = path.read_bytes()
    start = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, start + i * stride)
               for i in range(count)]
    for header in headers:
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        names = data[strings[4]:strings[4] + strings[5]]
        for pos in range(header[4], header[4] + header[5], header[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, pos)
            if names[name:].split(b'\0', 1)[0] == b'chosen':
                return {'value': value, 'section': index}
    raise AssertionError('missing chosen symbol')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    reference = reference_lld('ld.lld')
    bad = ['08', '09', '018', '019', '0789', '0009', '019K', '019m']
    controls = ['0', '00', '07', '010', '017', '077', '19', '89', '0x19', '010K', '017m', '19K']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-octal-') as temp:
        work = Path(temp)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(candidate)
        (work / 'entry.s').write_text('.global _start\n.text\n_start: mov $60,%eax\nmov $chosen,%edi\nsyscall\n')
        compile_result = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compile_result.returncode == 0, compile_result.stderr
        for flavor, ref in [('ld', 'ld'), ('ld.lld', reference)]:
            for route in ['script', 'defsym']:
                for literal in bad + controls:
                    text = 'SECTIONS { . = 0x400000; .text : { *(.text) } '
                    text += ('chosen = ' + literal + '; ' if route == 'script' else '') + '}'
                    (work / 'layout.ld').write_text(text)
                    options = ['-T', work / 'layout.ld', work / 'entry.o']
                    if route == 'defsym':
                        options += ['--defsym=chosen=' + literal]
                    results = {}
                    for label, linker in [('reference', ref), ('candidate', work / flavor)]:
                        out = work / (label + '.out')
                        out.unlink(missing_ok=True)
                        result = run([linker, *options, '-o', out])
                        item = {'status': result.returncode,
                                'stderr': result.stderr.decode(errors='replace'),
                                'output_exists': out.exists()}
                        if result.returncode == 0:
                            item.update(chosen(out))
                            item['exit'] = run([out]).returncode
                            assert item['exit'] == item['value'] % 256, item
                        else:
                            assert not out.exists(), item
                        results[label] = item
                    a, b = results['reference'], results['candidate']
                    agrees = ((a['status'] == 0) == (b['status'] == 0)
                              and (a['status'] != 0 or all(a[k] == b[k] for k in ['value', 'section', 'exit'])))
                    expected_mismatch = flavor == 'ld' and literal in bad
                    assert agrees != expected_mismatch, (flavor, route, literal, results)
                    rows.append({'flavor': flavor, 'route': route, 'literal': literal,
                                 'agrees': agrees, **results})
    record = {'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate': str(candidate),
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'gnu_version': run(['ld', '--version']).stdout.decode().splitlines()[0],
              'lld_version': run([reference, '--version']).stdout.decode().strip(),
              'cases': rows}
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(f'{len(rows)} cases; {sum(not row["agrees"] for row in rows)} mismatches')


if __name__ == '__main__':
    main()
