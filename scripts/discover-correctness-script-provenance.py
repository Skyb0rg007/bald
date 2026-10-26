#!/usr/bin/env python3
"""Reproduce open LLD script provenance findings using complete native links."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from reference_lld import reference_lld


def run(args):
    return subprocess.run(list(map(str, args)), capture_output=True, timeout=120)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def chosen(path):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', b, 58)
    hs = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * stride) for i in range(count)]
    h = hs[strings]
    section_names = b[h[4]:h[4] + h[5]]
    for h in hs:
        if h[1] != 2:
            continue
        n = hs[h[6]]
        names = b[n[4]:n[4] + n[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', b, pos)
            if names[name:].split(b'\0', 1)[0] == b'chosen':
                section = 'ABS' if index == 0xfff1 else section_names[hs[index][0]:].split(b'\0', 1)[0].decode()
                return {'value': value, 'section': section}
    raise AssertionError('missing chosen')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--source-commit', help='revision used to build --bald (defaults to checkout HEAD)')
    p.add_argument('--expect-fixed', action='store_true', help='require every reference comparison to agree')
    p.add_argument('--family', choices=['dot', 'subtraction', 'dot-builtins'], default='dot')
    args = p.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    candidate = out / 'ld.lld'
    candidate.unlink(missing_ok=True)
    candidate.symlink_to(bald)
    reference = Path(reference_lld('ld.lld')).resolve()
    # Preserve driver selection even though the actual executable is rust-lld.
    reference_driver = Path(reference_lld('ld.lld'))
    source = out / 'entry.s'
    source.write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    obj = out / 'entry.o'
    compile_args = ['clang', '-c', source, '-o', obj]
    compiled = run(compile_args)
    assert compiled.returncode == 0, compiled.stderr
    gnu_candidate = out / 'ld'
    gnu_candidate.unlink(missing_ok=True)
    gnu_candidate.symlink_to(bald)
    cases = []
    expressions = [
        ('. + 1', True), ('. - 2', True), ('. | 16', True),
        ('. & ~15', True), ('. ^ 16', True), ('start - .', True),
        ('start + .', True), ('start & .', True), ('start | .', True),
        ('start ^ .', True), ('. + .', True),
        ('ABSOLUTE(.) + 1', False), ('ABSOLUTE(. - 2)', False),
        ('ABSOLUTE(.) | 16', False), ('. - start', False),
        ('start + ABSOLUTE(.)', False), ('start + 2', False),
    ]
    if args.family == 'subtraction':
        expressions = [
            ('ABSOLUTE(start) - 2', True),
            ('ABSOLUTE(start) - 0', True),
            ('ABSOLUTE(start) - start', True),
            ('ABSOLUTE(start) + 2', False),
            ('ABSOLUTE(ABSOLUTE(start) - 2)', False),
            ('start - 2', False), ('start - start', False),
        ]
    if args.family == 'dot-builtins':
        expressions = [
            ('ALIGN(.,1)', True), ('ALIGN(.,16)', True),
            ('SEGMENT_START("unused",. + 3)', True),
            ('ALIGN(ABSOLUTE(.),16)', False), ('ALIGN(start,16)', False),
            ('SEGMENT_START("unused",.)', False),
            ('SEGMENT_START("unused",ABSOLUTE(.))', False),
            ('SEGMENT_START("unused",start)', False),
        ]
    for vma in [0x400000, 0x800000]:
        for after_data in [False, True]:
            for expression, mismatch in expressions:
                case = out / f'case-{len(cases):03d}'
                case.mkdir(exist_ok=True)
                text = f'SECTIONS {{ . = {vma}; .text : {{ start = .; *(.text) }} '
                if after_data:
                    text += '. = ALIGN(0x1000); .data : { LONG(1); } '
                text += f'chosen = {expression}; }}'
                script = case / 'layout.ld'
                script.write_text(text + '\n')
                results = {}
                linkers = [('reference', reference_driver), ('candidate', candidate)]
                if args.family in ('subtraction', 'dot-builtins'):
                    linkers += [('gnu_reference', Path('/usr/bin/ld')), ('gnu_candidate', gnu_candidate)]
                for label, linker in linkers:
                    image = case / label
                    image.unlink(missing_ok=True)
                    command = [linker, '-T', script, obj, '-o', image]
                    result = run(command)
                    record = {'command': list(map(str, command)), 'ok': result.returncode == 0,
                              'stderr': result.stderr.decode(errors='replace')}
                    if result.returncode == 0:
                        record['chosen'] = chosen(image)
                        record['sha256'] = digest(image)
                        record['exit'] = run([image]).returncode
                        assert record['exit'] == 7, record
                    else:
                        assert not image.exists(), record
                    results[label] = record
                a, b = (results[k] for k in ['reference', 'candidate'])
                differs = (a['ok'], a.get('chosen')) != (b['ok'], b.get('chosen'))
                assert differs == (mismatch and not args.expect_fixed), (expression, after_data, results)
                if args.family in ('subtraction', 'dot-builtins'):
                    assert results['gnu_reference']['ok'] and results['gnu_candidate']['ok']
                    assert results['gnu_reference']['chosen'] == results['gnu_candidate']['chosen'], results
                cases.append({'expression': expression, 'vma': vma, 'after_data': after_data,
                              'mismatch': differs, 'results': results})
    metadata = {'source_commit': args.source_commit or run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'expected_fixed': args.expect_fixed, 'checkout_commit': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'reproducer_sha256': digest(Path(__file__)),
                'candidate': str(bald), 'candidate_sha256': digest(bald),
                'reference': str(reference), 'reference_sha256': digest(reference),
                'reference_version': run([reference_driver, '--version']).stdout.decode().strip(),
                'gnu_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
                'compile_command': list(map(str, compile_args)), 'family': args.family, 'cases': cases}
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(f'{len(cases)} cases: {sum(c["mismatch"] for c in cases)} mismatches; '
          f'{sum(not c["mismatch"] for c in cases)} controls')


if __name__ == '__main__':
    main()
