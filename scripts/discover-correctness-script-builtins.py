#!/usr/bin/env python3
"""Record GNU NEXT/ALIGN and empty LD_FEATURE differences in full native ELF links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

# bald run as `ld` follows LLD unless asked (`ld.lld` follows it regardless);
# these links are compared with GNU ld, so they ask for its behaviour.
os.environ["BALD_PERSONALITY"] = "gnu"


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120)


def symbol(path, wanted):
    data = path.read_bytes()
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
            if names[name:].split(b'\0', 1)[0] == wanted.encode():
                return {'value': value, 'absolute': index == 0xfff1}
    raise AssertionError(f'missing {wanted}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--campaign', choices=['next', 'feature'], default='next')
    args = parser.parse_args()
    candidate = args.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-next-discovery-') as directory:
        work = Path(directory)
        (work / 'ld').symlink_to(candidate)
        (work / 'entry.s').write_text(
            '.globl _start\n.text\n_start: mov $60,%eax; mov $chosen,%edi; syscall\n')
        result = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert result.returncode == 0, result.stderr
        cases = []
        if args.campaign == 'next':
            for vma in [0x400000, 0x400004, 0x800000]:
                for expr in ['NEXT(s)', 'NEXT(.)', 'NEXT(ADDR(.text))',
                             'NEXT(ABSOLUTE(s))', 'NEXT(8)', 'NEXT(16)',
                             'ALIGN(s)', 'ALIGN(.)', 'ALIGN(ADDR(.text))',
                             'ABSOLUTE(ALIGN(s))', 'ABSOLUTE(ALIGN(.))']:
                    for placement in ['inside', 'outside']:
                        assignment = f'chosen = {expr};'
                        script = (f'SECTIONS {{ . = {vma}; .text : {{ s = .; *(.text) '
                                  + (assignment if placement == 'inside' else '')
                                  + ' } ' + (assignment if placement == 'outside' else '') + ' }')
                        cases.append({'vma': vma, 'expression': expr,
                                      'placement': placement, 'script': script})
        else:
            for feature in [None, '', ' ', ',', ', ,', 'SANE_EXPR',
                            ' SANE_EXPR ', ',SANE_EXPR,']:
                for expr in ['s + 1', 's * 2', 's & 255', 'MIN(s, 8)', 's - s']:
                    prefix = '' if feature is None else f'LD_FEATURE("{feature}") '
                    script = (prefix + 'SECTIONS { . = 0x400004; .text : { '
                              's = .; *(.text) } chosen = ' + expr + '; }')
                    cases.append({'feature': feature, 'expression': expr, 'script': script})
        for row in cases:
            script = row['script']
            (work / 'layout.ld').write_text(script)
            for name, linker in [('candidate', work / 'ld'), ('gnu', '/usr/bin/ld')]:
                out = work / name
                out.unlink(missing_ok=True)
                linked = run([linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                assert linked.returncode == 0, (script, linked.stderr)
                value = symbol(out, 'chosen')
                execution = run([out])
                assert execution.returncode == value['value'] % 256, (script, execution)
                row[name] = {**value, 'exit': execution.returncode}
            row['matches'] = row['candidate'] == row['gnu']
            rows.append(row)
    report = {
        'campaign': args.campaign,
        'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
        'candidate': str(candidate),
        'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
        'reference': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
        'cases': len(rows), 'mismatches': sum(not row['matches'] for row in rows),
        'rows': rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} cases, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
