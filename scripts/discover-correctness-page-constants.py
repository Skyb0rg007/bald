#!/usr/bin/env python3
"""Retain complete-link evidence for page constants in parse-time consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def decode(path, section):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    names_header = headers[strings]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    for header in headers:
        if names[header[0]:].split(b'\0', 1)[0] == section.encode():
            return {'type': header[1], 'address': header[3], 'size': header[5],
                    'bytes': data[header[4]:header[4] + header[5]].hex()}
    raise AssertionError(f'missing {section}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--family', choices=['fill', 'type'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    configurations = [[], ['-z', 'max-page-size=65536'],
                      ['-z', 'common-page-size=8192'],
                      ['-z', 'max-page-size=65536', '-z', 'common-page-size=8192']]
    expressions = ['CONSTANT(MAXPAGESIZE)', 'CONSTANT(COMMONPAGESIZE)',
                   '4096', '65536']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-page-constants-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        assembly = ('.globl _start\n.text\n_start: lea payload+1(%rip),%rsi; '
                    'xor %edi,%edi; mov $16,%ecx; '
                    '1: movzbl (%rsi),%eax; add %eax,%edi; inc %rsi; loop 1b; '
                    'mov $60,%eax; syscall\n' if args.family == 'fill' else
                    '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n')
        (work / 'entry.s').write_text(assembly)
        assembled = run([args.clang, '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert assembled.returncode == 0, assembled.stderr
        for mode in (['gnu', 'lld'] if args.family == 'fill' else ['gnu']):
            for options in configurations:
                for route in (['body', 'trailer'] if args.family == 'fill' else ['type']):
                    for expr in expressions:
                        if args.family == 'fill':
                            body = f'FILL({expr})' if route == 'body' else ''
                            trailer = f' = {expr}' if route == 'trailer' else ''
                            fragment = ('.data 0x401000 : { payload = .; BYTE(1) '
                                        + body + ' . += 16; BYTE(2) }' + trailer)
                            section = '.data'
                        else:
                            fragment = ('.custom 0x401000 (TYPE = 0x70000000 + ('
                                        + expr + ' / 4096)) : { BYTE(1) BYTE(2) }')
                            section = '.custom'
                        script = ('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                  + fragment + ' }')
                        (work / 'layout.ld').write_text(script)
                        row = {'mode': mode, 'options': options, 'route': route,
                               'expression': expr, 'script': script}
                        reference = Path('/usr/bin/ld') if mode == 'gnu' else args.lld.absolute()
                        for name, linker in [('reference', reference),
                                             ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            out = work / name
                            out.unlink(missing_ok=True)
                            command = [str(linker), *options, '-T', str(work / 'layout.ld'),
                                       str(work / 'entry.o'), '-o', str(out)]
                            linked = run(command)
                            record = {'command': command, 'returncode': linked.returncode,
                                      'stderr': linked.stderr.decode(errors='replace'),
                                      'output_exists': out.exists()}
                            if linked.returncode == 0:
                                record['section'] = decode(out, section)
                                record['native_exit'] = run([out]).returncode
                                expected = (sum(bytes.fromhex(record['section']['bytes'])[1:17]) % 256
                                            if args.family == 'fill' else 7)
                                assert record['native_exit'] == expected, record
                            row[name] = record
                        row['matches'] = all(row['reference'].get(key) == row['candidate'].get(key)
                                             for key in ['returncode', 'section', 'native_exit'])
                        rows.append(row)
    references = [Path('/usr/bin/ld'), args.lld.absolute()]
    report = {'family': args.family, 'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly,
              'references': {str(p): {'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in references},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
