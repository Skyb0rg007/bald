#!/usr/bin/env python3
"""Keep discarded DSO observations distinct from later same-name objects."""
import argparse
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location('dso_contract', Path(__file__).with_name('test-correctness-dso-defined.py'))
_dso = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_dso)
run, symbol, needed = _dso.run, _dso.symbol, _dso.needed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--raw', action='store_true')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    lld = Path(_dso._phase.reference_lld('ld.lld')).resolve()
    for name in ['ld', 'ld.lld']:
        link = out / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    entry_source, entry = out / 'entry.s', out / 'entry.o'
    entry_source.write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n')
    provider_source, provider = out / 'provider.s', out / 'provider.o'
    name = b'raw_\xff' if args.raw else b'foo'
    query = b'"' + name + b'"' if args.raw else name
    provider_source.write_bytes(b'.global ' + query + b'\n.type ' + query + b',@function\n.text\n' + query + b': mov $3,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
    assert run(['as', entry_source, '-o', entry])['status'] == 0
    assert run(['as', provider_source, '-o', provider])['status'] == 0
    library = out / 'libfoo.so'
    assert run(['/usr/bin/ld', '-shared', '-soname', library, provider, '-o', library])['status'] == 0
    script = out / 'script.ld'
    script.write_bytes(_dso.script('__expression__').encode().replace(b'__expression__', b'1 / DEFINED(' + query + b')'))

    def flags(dso_before, regular_before, active):
        before, after = [], []
        (before if dso_before else after).extend(['--no-as-needed' if active else '--as-needed', library])
        (before if regular_before else after).append(provider)
        return ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', *before, '-T', script, entry, *after]

    def link(tool, options, image, cache='0', retained=False):
        old = image.read_bytes() if image.exists() else None
        if not retained:
            image.unlink(missing_ok=True)
        result = run([tool, *(['-flavor', 'gnu'] if tool == lld else []), *options, '-o', image], cache)
        if result['status'] == 0:
            result['symbol'] = symbol(image)
            result['needed'] = needed(image)
            result['exit'] = run([image])['status']
            assert result['exit'] == 7, result
        else:
            assert not image.exists() or retained and image.read_bytes() == old, result
        return result

    rows = []
    for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
        tool = out / ('ld' if flavor == 'gnu' else 'ld.lld')
        for dso_before in [False, True]:
            for regular_before in [False, True]:
                for active in [False, True]:
                    case = out / f'case-{len(rows):03d}'
                    case.mkdir(exist_ok=True)
                    options = flags(dso_before, regular_before, active)
                    row = {'flavor': flavor, 'raw': args.raw, 'symbol_hex': name.hex(), 'dso_before': dso_before, 'regular_before': regular_before, 'active': active}
                    row['reference'] = link(reference, options, case / 'reference')
                    if not args.reference_only:
                        row['candidate'] = link(tool, options, case / 'candidate')
                        a, b = row['reference'], row['candidate']
                        row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                          and (a['status'] != 0 or all(a[k] == b.get(k) for k in ['symbol', 'needed', 'exit'])))
                    rows.append(row)
    retained_rows = []
    if not args.reference_only:
        for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
            tool = out / ('ld' if flavor == 'gnu' else 'ld.lld')
            for family in ['activation', 'regular-order']:
                work = out / (flavor + '-' + family)
                work.mkdir(exist_ok=True)
                response, image = work / 'options.rsp', work / 'retained'
                for enabled in [True, False, True]:
                    options = flags(True, enabled if family == 'regular-order' else False,
                                    enabled if family == 'activation' else False)
                    response.write_text(' '.join(map(str, options)))
                    row = {'flavor': flavor, 'raw': args.raw, 'symbol_hex': name.hex(), 'family': family, 'enabled': enabled}
                    row['reference'] = link(reference, ['@' + str(response)], work / 'reference')
                    row['candidate'] = link(tool, ['@' + str(response)], image, str(image) + '.cache', True)
                    row['fresh'] = link(tool, ['@' + str(response)], work / 'fresh')
                    a, b, c = [row[key] for key in ['reference', 'candidate', 'fresh']]
                    row['matches'] = ((a['status'] == 0) == (b['status'] == 0) == (c['status'] == 0)
                                      and (a['status'] != 0 or all(a[k] == b.get(k) == c.get(k) for k in ['symbol', 'needed', 'exit'])))
                    if b['status'] == c['status'] == 0:
                        row['matches'] &= image.read_bytes() == (work / 'fresh').read_bytes()
                    retained_rows.append(row)
    mismatches = sum(row.get('matches') is False for row in rows + retained_rows)
    (out / 'results.json').write_text(json.dumps({'rows': rows, 'retained': retained_rows, 'mismatches': mismatches}, indent=2) + '\n')
    print(f'{len(rows)} mixed-provider pairs, {len(retained_rows)} retained edits, {mismatches} mismatches')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
