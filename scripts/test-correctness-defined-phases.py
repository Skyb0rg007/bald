#!/usr/bin/env python3
"""Compare ordered input/defsym/script visibility in early arithmetic phases."""
import argparse
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location('phase_contract', Path(__file__).with_name('test-correctness-expression-phases.py'))
_phase = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_phase)
run, symbol = _phase.run, _phase.symbol


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--reference-only', action='store_true')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    lld = Path(_phase.reference_lld('ld.lld')).resolve()
    for name in ['ld', 'ld.lld']:
        link = out / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    source = out / 'entry.s'
    source.write_bytes(b'.global _start, absolute_input, "raw_\xff"\n'
                       b'.set absolute_input,3\n.set "raw_\xff",3\n.text\n'
                       b'_start: mov $60,%eax; mov $7,%edi; syscall\n'
                       b'.section .note.GNU-stack,"",@progbits\n')
    obj = out / 'entry.o'
    assert run(['as', source, '-o', obj])['status'] == 0
    rows = []
    kinds = ['input-before', 'input-after', 'raw-before', 'raw-after',
             'defsym-before', 'defsym-after', 'script-before', 'script-after', 'missing']
    for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
        for partial in [False, True]:
            for body in [False, True]:
                for kind in kinds:
                    case = out / f'case-{len(rows):03d}'
                    case.mkdir(exist_ok=True)
                    name = b'"raw_\xff"' if kind.startswith('raw') else (
                        b'absolute_input' if kind.startswith('input') else b'option')
                    if kind == 'missing':
                        expression = b'DEFINED(absent) ? 1 / . : 3'
                    else:
                        expression = b'DEFINED(' + name + b') ? 3 : 1 / .'
                    assignment = b'chosen = ' + expression + b';'
                    text = b'option = 3; ' if kind == 'script-before' else b''
                    text += (b'SECTIONS { . = 0x400000; .text : { *(.text) '
                             + (assignment if body else b'') + b' } '
                             + (b'' if body else assignment)
                             + (b' option = 3;' if kind == 'script-after' else b'') + b' }')
                    script = case / 'script.ld'
                    script.write_bytes(text)
                    options = ['-r'] if partial else []
                    if kind in ['input-before', 'raw-before']:
                        options += [obj, '-T', script]
                    elif kind == 'defsym-before':
                        options += ['--defsym=option=3', '-T', script, obj]
                    elif kind == 'defsym-after':
                        options += ['-T', script, '--defsym=option=3', obj]
                    else:
                        options += ['-T', script, obj]
                    row = {'flavor': flavor, 'partial': partial, 'body': body,
                           'kind': kind, 'script_hex': text.hex()}
                    tools = [('reference', reference)]
                    if not args.reference_only:
                        tools.append(('candidate', out / ('ld' if flavor == 'gnu' else 'ld.lld')))
                    for label, tool in tools:
                        image = case / label
                        image.unlink(missing_ok=True)
                        result = run([tool, *(['-flavor', 'gnu'] if tool == lld else []),
                                      *options, '-o', image])
                        result['published'] = image.exists()
                        if result['status'] == 0:
                            result['symbol'] = symbol(image)
                            if not partial:
                                result['exit'] = run([image])['status']
                                assert result['exit'] == 7, row
                        else:
                            assert not image.exists(), row
                        row[label] = result
                    if not args.reference_only:
                        a, b = row['reference'], row['candidate']
                        row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                          and (a['status'] != 0 or a['symbol'] == b.get('symbol')))
                    rows.append(row)
    mismatches = [index for index, row in enumerate(rows) if row.get('matches') is False]
    (out / 'results.json').write_text(json.dumps({'rows': rows, 'mismatches': mismatches}, indent=2) + '\n')
    print(f'{len(rows)} ordered definition pairs, {len(mismatches)} mismatches')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
