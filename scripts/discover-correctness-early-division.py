#!/usr/bin/env python3
"""Record reference/candidate arithmetic diagnostics during script link phases."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from reference_lld import reference_lld


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=60)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def symbol(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    shstr = headers[strings]
    sections = data[shstr[4]:shstr[4] + shstr[5]]
    for header in headers:
        if header[1] != 2:
            continue
        names_header = headers[header[6]]
        names = data[names_header[4]:names_header[4] + names_header[5]]
        for pos in range(header[4], header[4] + header[5], header[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, pos)
            if names[name:].split(b'\0', 1)[0] == b'chosen':
                section = 'ABS' if index == 0xfff1 else sections[headers[index][0]:].split(b'\0', 1)[0].decode()
                return {'value': value, 'section': section}
    raise AssertionError('missing chosen')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    for flavor in ['ld', 'ld.lld']:
        path = out / flavor
        path.unlink(missing_ok=True)
        path.symlink_to(bald)
    source = out / 'entry.s'
    source.write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n')
    obj = out / 'entry.o'
    compile_command = ['clang', '-c', source, '-o', obj]
    compiled = run(compile_command)
    assert compiled.returncode == 0, compiled.stderr
    expressions = [
        ('. / .', 'mismatch'), ('. % .', 'mismatch'),
        ('1 / .', 'mismatch'), ('1 % .', 'mismatch'),
        ('3 / ABSOLUTE(.)', 'mismatch'), ('3 / (. - start)', 'mismatch'),
        ('1 / (. + 1)', 'control'), ('1 % (. + 1)', 'control'),
        ('. / 2', 'control'), ('3 / 2', 'control'),
        ('1 / 0', 'reject'), ('1 % 0', 'reject'),
    ]
    reference = Path(reference_lld('ld.lld'))
    cases = []
    for flavor, ref in [('ld', Path('/usr/bin/ld')), ('ld.lld', reference)]:
        for vma in [0x400000, 0x800000]:
            for inside in [False, True]:
                for expression, kind in expressions:
                    case = out / f'case-{len(cases):03d}'
                    case.mkdir(exist_ok=True)
                    assignment = f'chosen = {expression}; '
                    text = f'SECTIONS {{ . = {vma}; .text : {{ start = .; *(.text) '
                    text += (assignment if inside else '') + '} '
                    text += ('' if inside else assignment) + '}\n'
                    script = case / 'layout.ld'
                    script.write_text(text)
                    results = {}
                    for label, tool in [('reference', ref), ('candidate', out / flavor)]:
                        image = case / label
                        image.unlink(missing_ok=True)
                        command = [tool, '-T', script, obj, '-o', image]
                        linked = run(command)
                        record = {'command': list(map(str, command)), 'status': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': image.exists()}
                        if linked.returncode == 0:
                            record['symbol'] = symbol(image)
                            record['sha256'] = digest(image)
                            record['exit'] = run([image]).returncode
                            assert record['exit'] == 7, record
                        results[label] = record
                    a, b = results['reference'], results['candidate']
                    if kind == 'mismatch':
                        assert a['status'] != 0 and b['status'] == 0, results
                        assert 'by zero' in a['stderr'], results
                    elif kind == 'reject':
                        assert a['status'] != 0 and b['status'] != 0, results
                    else:
                        assert a['status'] == 0 and b['status'] == 0, results
                        assert a['symbol'] == b['symbol'], results
                    cases.append({'flavor': flavor, 'vma': vma, 'inside': inside,
                                  'expression': expression, 'kind': kind, 'script': text,
                                  'results': results})
    record = {'build_source': args.build_source, 'checkout_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_sha256': digest(bald), 'reproducer_sha256': digest(__file__),
              'gnu_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
              'lld_version': run([reference, '--version']).stdout.decode().strip(),
              'reference_sha256': {'gnu': digest('/usr/bin/ld'), 'lld': digest(reference.resolve())},
              'compile_command': list(map(str, compile_command)), 'cases': cases}
    (out / 'results.json').write_text(json.dumps(record, indent=2) + '\n')
    print(f'{len(cases)} pairs: ' + ', '.join(f'{sum(c["kind"] == kind for c in cases)} {kind}'
                                            for kind in ['mismatch', 'control', 'reject']))


if __name__ == '__main__':
    main()
