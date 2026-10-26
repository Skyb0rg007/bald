#!/usr/bin/env python3
"""Compare quoted expression identities in complete ELF links and native runs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=60,
                          env={**os.environ, 'BALD_CACHE': '0'})


def symbol(path):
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
            if names[name:].split(b'\0', 1)[0] == b'chosen':
                return {'value': value, 'absolute': index == 0xfff1}
    raise AssertionError('missing chosen')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--gnu', type=Path, default=Path('/usr/bin/ld'))
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-quoted-expressions-') as directory:
        work = Path(directory)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(candidate)
        for name in ['SIZEOF_HEADERS', 'sizeof_headers', 'FFH', 'ABCh', 'ordinary']:
            for definition in ['absent', 'object', 'script']:
                source = ('.globl _start\n.text\n_start: mov $60,%eax; '
                          'mov $chosen,%edi; syscall\n')
                if definition == 'object':
                    source += f'.globl "{name}"\n.set "{name}",19\n'
                (work / 'entry.s').write_text(source)
                compiled = run([args.clang, '-c', work / 'entry.s', '-o', work / 'entry.o'])
                assert compiled.returncode == 0, compiled.stderr
                for vma in [0x400000, 0x800000]:
                    for inside in [False, True]:
                        assignment = f'chosen = "{name}"; '
                        script = (f'SECTIONS {{ . = {vma}; .text : {{ *(.text) '
                                  + (assignment if inside else '') + '} '
                                  + (f'"{name}" = 19; ' if definition == 'script' else '')
                                  + ('' if inside else assignment) + '}')
                        (work / 'layout.ld').write_text(script)
                        for flavor, reference, flags in [
                                ('ld', args.gnu, []),
                                ('ld.lld', args.lld, ['-flavor', 'gnu'])]:
                            row = {'name': name, 'definition': definition, 'vma': vma,
                                   'inside': inside, 'flavor': flavor, 'script': script}
                            for label, tool, extra in [
                                    ('reference', reference, flags),
                                    ('candidate', work / flavor, [])]:
                                output = work / label
                                output.unlink(missing_ok=True)
                                argv = [tool, *extra, '-T', work / 'layout.ld',
                                        work / 'entry.o', '-o', output]
                                linked = run(argv)
                                result = {'argv': list(map(str, argv)), 'status': linked.returncode,
                                          'stderr': linked.stderr.decode(errors='replace'),
                                          'output_exists': output.exists()}
                                if linked.returncode == 0:
                                    result.update(symbol(output))
                                    result['exit'] = run([output]).returncode
                                    assert result['exit'] == result['value'] % 256, result
                                    result['sha256'] = hashlib.sha256(output.read_bytes()).hexdigest()
                                else:
                                    assert not output.exists(), result
                                row[label] = result
                            a, b = row['reference'], row['candidate']
                            row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                              and (a['status'] != 0 or all(
                                                  a[k] == b[k] for k in ['value', 'absolute', 'exit'])))
                            rows.append(row)
    report = {
        'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
        'candidate': str(candidate),
        'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
        'references': {str(tool): {'version': run([tool, *(['-flavor', 'gnu'] if tool == args.lld else []), '--version']).stdout.decode().strip(),
                                  'sha256': hashlib.sha256(tool.read_bytes()).hexdigest()}
                       for tool in [args.gnu, args.lld]},
        'clang': shutil.which(args.clang),
        'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
