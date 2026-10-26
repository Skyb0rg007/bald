#!/usr/bin/env python3
"""Complete phase-sensitive expression and retained-link regression matrix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from reference_lld import reference_lld


def run(argv, cache='0'):
    result = subprocess.run(list(map(str, argv)), capture_output=True, timeout=60,
                            env={**os.environ, 'BALD_CACHE': cache})
    return {'command': list(map(str, argv)), 'status': result.returncode,
            'stderr': result.stderr.decode(errors='replace')}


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
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--keep-going', action='store_true')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out.resolve()
    binary = args.bald.resolve()
    lld = Path(reference_lld('ld.lld')).resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': lld}
    for flavor, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        link = out / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    source = out / 'entry.s'
    source.write_text('.global _start, absolute_input, section_input\n'
                      '.set absolute_input,3\n.text\n'
                      '_start: mov $60,%eax; mov $7,%edi; syscall\n'
                      '.data\nsection_input: .long 3\n'
                      '.section .note.GNU-stack,"",@progbits\n')
    obj = out / 'entry.o'
    assert run(['clang', '-c', source, '-o', obj])['status'] == 0
    used_source = out / 'used.s'
    used_source.write_text('.global _start\n.text\n'
                           '_start: mov $chosen,%r8d; mov $60,%eax; mov $7,%edi; syscall\n'
                           '.section .note.GNU-stack,"",@progbits\n')
    used_obj = out / 'used.o'
    assert run(['clang', '-c', used_source, '-o', used_obj])['status'] == 0
    expressions = [
        '1 / absolute_input', '1 / section_input', '1 / option',
        'DEFINED(absolute_input) ? 3 : 1 / .', 'DEFINED(absent) ? 1 / . : 3',
        '1 / ADDR(.text)', '1 / ABSOLUTE(ADDR(.text))',
        '1 / (ABSOLUTE(ADDR(.text)) - 1)', '1 / SIZEOF(.text)',
        '1 / ALIGNOF(.text)', '1 / CONSTANT(MAXPAGESIZE)',
        '1 / early', '1 / (early - 1)', '1 / .', '1 / (. + 1)',
        '0 && (1 / .)', '1 || (1 / .)', '0 ? 1 / . : 3',
    ]
    rows = []
    for flavor in references:
        candidate = out / ('ld' if flavor == 'gnu' else 'ld.lld')
        reference = references[flavor]
        for partial in [False, True]:
            for body in [False, True]:
                for expression in expressions:
                    case = out / f'case-{len(rows):03d}'
                    case.mkdir(exist_ok=True)
                    assignment = f'chosen = {expression};'
                    text = ('early = . + 1; SECTIONS { . = 0x400000; '
                            '.text : { *(.text) ' + (assignment if body else '')
                            + ' } ' + ('' if body else assignment) + ' .data ALIGN(0x1000) : { *(.data) } }')
                    script = case / 'script.ld'
                    script.write_text(text)
                    flags = ['-r'] if partial else []
                    flags += ['--defsym=option=3', '-T', script, obj]
                    row = {'flavor': flavor, 'partial': partial, 'body': body,
                           'expression': expression, 'script': text}
                    tools = [('reference', reference)]
                    if not args.reference_only:
                        tools.append(('candidate', candidate))
                    for label, tool in tools:
                        image = case / label
                        image.unlink(missing_ok=True)
                        result = run([tool, *(['-flavor', 'gnu'] if tool == lld else []),
                                      *flags, '-o', image])
                        result['published'] = image.exists()
                        if result['status'] == 0:
                            result['symbol'] = symbol(image)
                            if not partial:
                                result['exit'] = run([image])['status']
                                assert result['exit'] == 7, result
                        else:
                            assert not image.exists(), result
                        row[label] = result
                    if not args.reference_only:
                        a, b = row['reference'], row['candidate']
                        row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                          and (a['status'] != 0 or a['symbol'] == b.get('symbol')))
                        assert row['matches'] or args.keep_going, row
                    rows.append(row)
    # Required and unused PROVIDE declarations must be distinguished by the link.
    for flavor in references:
        for used in [False, True]:
            for expression in ['1 / .', '1 / (. + 1)']:
                script = out / 'provide.ld'
                text = ('SECTIONS { . = 0x400000; .text : { *(.text) } '
                        f'PROVIDE(chosen = {expression}); .data ALIGN(0x1000) : {{ *(.data) }} }}')
                script.write_text(text)
                row = {'flavor': flavor, 'provide_used': used, 'script': text}
                tools = [('reference', references[flavor])]
                if not args.reference_only:
                    tools.append(('candidate', out / ('ld' if flavor == 'gnu' else 'ld.lld')))
                for label, tool in tools:
                    image = out / f'provide-{label}'
                    image.unlink(missing_ok=True)
                    result = run([tool, *(['-flavor', 'gnu'] if tool == lld else []),
                                  '-T', script, used_obj if used else obj, '-o', image])
                    if result['status'] == 0:
                        result['symbol'] = symbol(image)
                        assert run([image])['status'] == 7, result
                    row[label] = result
                if not args.reference_only:
                    a, b = row['reference'], row['candidate']
                    row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                      and (a['status'] != 0 or a['symbol'] == b.get('symbol')))
                    assert row['matches'] or args.keep_going, row
                rows.append(row)
    retained = []
    mismatches = sum(row.get('matches') is False for row in rows)
    if not args.reference_only and not mismatches:
        for flavor in references:
            tool = out / ('ld' if flavor == 'gnu' else 'ld.lld')
            script = out / 'retained.ld'
            image = out / f'retained-{flavor}'
            for expression in ['1 / (. + 1)', '1 / .', '1 / (. + 1)']:
                script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                                  f'chosen = {expression}; .data ALIGN(0x1000) : {{ *(.data) }} }}')
                old = image.read_bytes() if image.exists() else None
                result = run([tool, '-T', script, obj, '-o', image], str(image) + '.cache')
                if expression == '1 / .':
                    assert result['status'] != 0, result
                    assert not image.exists() or image.read_bytes() == old
                else:
                    assert result['status'] == 0, result
                    fresh = out / f'fresh-{flavor}'
                    assert run([tool, '-T', script, obj, '-o', fresh])['status'] == 0
                    assert image.read_bytes() == fresh.read_bytes()
                    assert run([image])['status'] == 7
                retained.append(result)
    record = {'candidate_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'reference_only': args.reference_only, 'rows': rows, 'retained': retained}
    (out / 'results.json').write_text(json.dumps(record, indent=2) + '\n')
    print(f'{len(rows)} complete pairs, {len(retained)} retained edits, {mismatches} mismatches')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
