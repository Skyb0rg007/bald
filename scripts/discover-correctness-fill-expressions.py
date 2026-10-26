#!/usr/bin/env python3
"""Compare full ELF links for GNU fill spelling and builtin evaluation contexts."""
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


def decode(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    names_header = headers[strings]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    for header in headers:
        if names[header[0]:].split(b'\0', 1)[0] == b'.data':
            return {'address': header[3], 'size': header[5],
                    'bytes': data[header[4]:header[4] + header[5]].hex()}
    raise AssertionError('missing .data')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--family', choices=['absolute', 'builtins'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    expressions = (['ABSOLUTE(0x12)', 'ABSOLUTE(0x1234)', 'ABSOLUTE(0x01234)',
                    'ABSOLUTE((0x1234))', '(ABSOLUTE(0x1234))',
                    'ABSOLUTE(ABSOLUTE(0x1234))', 'ABSOLUTE(0x123456789a)',
                    '0x12', '0x1234', '(0x1234)', '+0x1234',
                    'ABSOLUTE(0x1234 + 0)', '(0x1234 + 0)', '4660']
                   if args.family == 'absolute' else
                   ['ALIGN(1,16)', 'ALIGN(17,16)', 'ALIGN(0x1234,256)',
                    'CONSTANT(MAXPAGESIZE)', 'CONSTANT(COMMONPAGESIZE)',
                    '16', '32', '0x1300', 'ALIGN(16)', 'ABSOLUTE(16)', '0'])
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-fill-expressions-') as directory:
        work = Path(directory)
        (work / 'ld').symlink_to(candidate)
        (work / 'ld.lld').symlink_to(candidate)
        (work / 'entry.s').write_text(
            '.globl _start\n.text\n_start: lea payload+1(%rip),%rsi; '
            'xor %edi,%edi; mov $16,%ecx; '
            '1: movzbl (%rsi),%eax; add %eax,%edi; inc %rsi; loop 1b; '
            'mov $60,%eax; syscall\n')
        assembled = run([args.clang, '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert assembled.returncode == 0, assembled.stderr
        for mode in ['gnu', 'lld']:
            for route in ['body', 'trailer']:
                for expr in expressions:
                    fill = f'FILL({expr})' if route == 'body' else ''
                    trailer = '' if route == 'body' else f' = {expr}'
                    script = ('SECTIONS { . = 0x400000; .text : { *(.text) } '
                              '.data 0x401000 : { payload = .; BYTE(1) '
                              + fill + ' . += 16; BYTE(2) tail = .; }' + trailer + ' }')
                    (work / 'layout.ld').write_text(script)
                    row = {'mode': mode, 'route': route, 'expression': expr, 'script': script}
                    reference = '/usr/bin/ld' if mode == 'gnu' else args.lld.absolute()
                    for name, linker in [('reference', reference),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / name
                        out.unlink(missing_ok=True)
                        command = [str(linker), '-T', str(work / 'layout.ld'),
                                   str(work / 'entry.o'), '-o', str(out)]
                        linked = run(command)
                        record = {'command': command, 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if linked.returncode == 0:
                            record['data'] = decode(out)
                            executed = run([out])
                            record['native_exit'] = executed.returncode
                            assert executed.returncode == sum(bytes.fromhex(record['data']['bytes'])[1:17]) % 256
                        row[name] = record
                    row['matches'] = (row['reference']['returncode'] == row['candidate']['returncode']
                                      and row['reference'].get('data') == row['candidate'].get('data')
                                      and row['reference'].get('native_exit') == row['candidate'].get('native_exit'))
                    rows.append(row)
    report = {'family': args.family, 'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'references': {str(p): {'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(Path(p).read_bytes()).hexdigest()}
                             for p in ['/usr/bin/ld', str(args.lld.absolute())]},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
