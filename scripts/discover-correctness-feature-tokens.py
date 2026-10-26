#!/usr/bin/env python3
"""Compare GNU LD_FEATURE token spelling/whitespace through complete links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def chosen(image):
    data = image.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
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
    raise AssertionError('missing chosen')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    assembly = '.globl _start\n.text\n_start: mov $chosen,%edi; shr $20,%edi; mov $60,%eax; syscall\n'
    features = ['sane_expr', 'SaNe_ExPr', 'SANE_EXPR\t', 'SANE_EXPR\n',
                'SANE_EXPR\r', 'SANE_EXPR\v', 'SANE_EXPR\f',
                'SANE_EXPR\tSANE_EXPR', '\tsane_expr\t',
                '\t', '\n', '\r', '\v', '\f',
                'SANE_EXPR', ' SANE_EXPR ', 'SANE_EXPR,SANE_EXPR', '', ' , ',
                'BOGUS', 'SANE_EXPR BOGUS', 'SANE_EXPR\u00a0']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-feature-tokens-') as directory:
        work = Path(directory)
        (work / 'ld').symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        result = run(['as', work / 'entry.s', '-o', work / 'entry.o'])
        assert result.returncode == 0, result.stderr
        for route in ['direct', 'include']:
            for feature in features:
                directive = 'LD_FEATURE("' + feature + '")'
                (work / 'included.ld').write_text(directive)
                prefix = directive if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                layout = 'SECTIONS { . = 0x400004; .text : { s = .; *(.text) } chosen = s * 2; }'
                script = prefix + '\n' + layout
                (work / 'layout.ld').write_text(script)
                row = {'route': route, 'feature': feature, 'script': script,
                       'included_script': directive}
                for label, linker in [('reference', Path('/usr/bin/ld')), ('candidate', work / 'ld')]:
                    image = work / label
                    image.unlink(missing_ok=True)
                    command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', image]
                    result = run(command)
                    record = {'command': list(map(str, command)), 'status': result.returncode,
                              'stderr': result.stderr.decode(errors='replace'), 'output_exists': image.exists()}
                    if result.returncode == 0:
                        record.update(chosen(image))
                        record['native_exit'] = run([image]).returncode
                        assert record['native_exit'] == record['value'] >> 20
                    else:
                        assert not image.exists(), record
                    row[label] = record
                row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                     for k in ['status', 'value', 'section', 'native_exit'])
                rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'build_source': args.build_source, 'candidate_sha256': digest(candidate),
              'reference_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
              'reference_sha256': digest(Path('/usr/bin/ld')), 'assembly': assembly,
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
