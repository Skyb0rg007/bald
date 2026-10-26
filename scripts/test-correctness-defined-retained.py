#!/usr/bin/env python3
"""Compare retained definition and response-order edits with fresh/reference links."""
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
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    lld = Path(_phase.reference_lld('ld.lld')).resolve()
    rows = []
    for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
        tool = out / ('ld' if flavor == 'gnu' else 'ld.lld')
        tool.unlink(missing_ok=True)
        tool.symlink_to(binary)
        for family in ['object-ascii', 'object-raw', 'response-order']:
            work = out / (flavor + '-' + family)
            work.mkdir(exist_ok=True)
            source, obj, script, response = [work / name for name in ['entry.s', 'entry.o', 'script.ld', 'options.rsp']]
            image = work / 'retained'
            query = b'"raw_\xff"' if family == 'object-raw' else b'optional'
            text = (b'SECTIONS { . = 0x400000; .text : { *(.text) } chosen = DEFINED('
                    + query + b') ? 3 : 1 / .; }')
            script.write_bytes(text)
            for enabled in [True, False, True]:
                entry = (b'.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
                         b'.section .note.GNU-stack,"",@progbits\n')
                if enabled and family != 'response-order':
                    entry += b'.global ' + query + b'\n.set ' + query + b',3\n'
                source.write_bytes(entry)
                assert run(['as', source, '-o', obj])['status'] == 0
                if family == 'response-order':
                    options = (['--defsym=optional=3', '-T', script, obj] if enabled else
                               ['-T', script, '--defsym=optional=3', obj])
                    response.write_text(' '.join(map(str, options)))
                    options = ['@' + str(response)]
                else:
                    options = [obj, '-T', script]
                before = image.read_bytes() if image.exists() else None
                row = {'flavor': flavor, 'family': family, 'enabled': enabled, 'script_hex': text.hex()}
                for label, linker, output, cache in [
                    ('reference', reference, work / 'reference', '0'),
                    ('candidate', tool, image, str(image) + '.cache'),
                    ('fresh', tool, work / 'fresh', '0')]:
                    if label != 'candidate':
                        output.unlink(missing_ok=True)
                    result = run([linker, *(['-flavor', 'gnu'] if linker == lld else []),
                                  *options, '-o', output], cache)
                    if result['status'] == 0:
                        result['symbol'] = symbol(output)
                        result['exit'] = run([output])['status']
                        assert result['exit'] == 7, result
                    elif label == 'candidate':
                        assert not output.exists() or output.read_bytes() == before, result
                    else:
                        assert not output.exists(), result
                    row[label] = result
                ref, retained, fresh = [row[key] for key in ['reference', 'candidate', 'fresh']]
                row['matches'] = ((ref['status'] == 0) == (retained['status'] == 0) == (fresh['status'] == 0)
                                  and (ref['status'] != 0 or ref['symbol'] == retained.get('symbol') == fresh.get('symbol')))
                if retained['status'] == fresh['status'] == 0:
                    row['matches'] &= image.read_bytes() == (work / 'fresh').read_bytes()
                rows.append(row)
    mismatches = sum(not row['matches'] for row in rows)
    (out / 'results.json').write_text(json.dumps({'rows': rows, 'mismatches': mismatches}, indent=2) + '\n')
    print(f'{len(rows)} retained definition/order edits, {mismatches} mismatches')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
