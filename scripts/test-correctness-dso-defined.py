#!/usr/bin/env python3
"""Bounded DSO DEFINED ordering, weak/missing and as-needed controls."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

_spec = importlib.util.spec_from_file_location('phase_contract', Path(__file__).with_name('test-correctness-expression-phases.py'))
_phase = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_phase)
run, symbol = _phase.run, _phase.symbol


def needed(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride) for i in range(count)]
    names = []
    for header in headers:
        if header[1] != 6:
            continue
        strings = headers[header[6]]
        table = data[strings[4]:strings[4] + strings[5]]
        for at in range(header[4], header[4] + header[5], 16):
            tag, value = struct.unpack_from('<QQ', data, at)
            if tag == 1:
                names.append(table[value:].split(b'\0', 1)[0].decode())
    return sorted(names)


def script(expression):
    return ('ENTRY(_start) SECTIONS { . = 0x400000 + SIZEOF_HEADERS; '
            '.interp : { *(.interp) } .hash : { *(.hash) } .gnu.hash : { *(.gnu.hash) } '
            '.dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } '
            '.gnu.version : { *(.gnu.version) } .gnu.version_r : { *(.gnu.version_r) } '
            '.rela.dyn : { *(.rela.dyn) } . = ALIGN(0x1000); .text : { *(.text) } '
            'chosen = ' + expression + '; . = ALIGN(0x1000); .data : { *(.data) } '
            '.dynamic : { *(.dynamic) } .bss : { *(.bss) } }')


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
    source, obj = out / 'entry.s', out / 'entry.o'
    source.write_text('.global _start\n.weak weak_missing\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n')
    assert run(['as', source, '-o', obj])['status'] == 0
    libsource, libobj, library = out / 'lib.s', out / 'lib.o', out / 'libdep.so'

    def build_library(present=True):
        text = '.text\n'
        if present:
            text += '.global provider\n.type provider,@function\nprovider: mov $3,%eax; ret\n'
        text += '.weak weak_provider\n.type weak_provider,@function\nweak_provider: mov $3,%eax; ret\n.section .note.GNU-stack,"",@progbits\n'
        libsource.write_text(text)
        assert run(['as', libsource, '-o', libobj])['status'] == 0
        assert run(['/usr/bin/ld', '-shared', '-soname', library, libobj, '-o', library])['status'] == 0

    build_library()
    expressions = [f'DEFINED({name}) ? 3 : 5' for name in ['provider', 'weak_provider', 'missing', 'weak_missing']]
    expressions += ['DEFINED(provider) ? 3 : 1 / .', 'DEFINED(provider) ? 1 / . : 3']
    rows = []
    for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
        for before in [False, True]:
            for as_needed in [False, True]:
                for expression in expressions:
                    case = out / f'case-{len(rows):03d}'
                    case.mkdir(exist_ok=True)
                    scriptfile = case / 'script.ld'
                    text = script(expression)
                    scriptfile.write_text(text)
                    flags = ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
                    provider = [*(['--as-needed'] if as_needed else []), library]
                    flags += [*provider, '-T', scriptfile, obj] if before else ['-T', scriptfile, *provider, obj]
                    row = {'flavor': flavor, 'before': before, 'as_needed': as_needed,
                           'expression': expression, 'script': text}
                    tools = [('reference', reference)]
                    if not args.reference_only:
                        tools.append(('candidate', out / ('ld' if flavor == 'gnu' else 'ld.lld')))
                    for label, tool in tools:
                        image = case / label
                        image.unlink(missing_ok=True)
                        result = run([tool, *(['-flavor', 'gnu'] if tool == lld else []), *flags, '-o', image])
                        result['published'] = image.exists()
                        if result['status'] == 0:
                            result['symbol'] = symbol(image)
                            result['needed'] = needed(image)
                            result['exit'] = run([image])['status']
                            assert result['exit'] == 7, result
                        else:
                            assert not image.exists(), result
                        row[label] = result
                    if not args.reference_only:
                        a, b = row['reference'], row['candidate']
                        row['matches'] = ((a['status'] == 0) == (b['status'] == 0)
                                          and (a['status'] != 0 or all(a[k] == b.get(k) for k in ['symbol', 'needed', 'exit'])))
                    rows.append(row)
    retained = []
    if not args.reference_only:
        for flavor, reference in [('gnu', Path('/usr/bin/ld')), ('lld', lld)]:
            tool = out / ('ld' if flavor == 'gnu' else 'ld.lld')
            for family in ['library', 'order']:
                work = out / (flavor + '-' + family)
                work.mkdir(exist_ok=True)
                scriptfile, response, image = work / 'script.ld', work / 'options.rsp', work / 'retained'
                scriptfile.write_text(script('DEFINED(provider) ? 3 : 1 / .'))
                for enabled in [True, False, True]:
                    build_library(enabled if family == 'library' else True)
                    flags = ['-dynamic-linker', '/lib64/ld-linux-x86-64.so.2']
                    flags += (['-T', scriptfile, library, obj] if family == 'order' and not enabled
                              else [library, '-T', scriptfile, obj])
                    response.write_text(' '.join(map(str, flags)))
                    old = image.read_bytes() if image.exists() else None
                    row = {'flavor': flavor, 'family': family, 'enabled': enabled}
                    for label, linker, destination, cache in [('reference', reference, work / 'reference', '0'),
                            ('candidate', tool, image, str(image) + '.cache'), ('fresh', tool, work / 'fresh', '0')]:
                        if label != 'candidate':
                            destination.unlink(missing_ok=True)
                        result = run([linker, *(['-flavor', 'gnu'] if linker == lld else []), '@' + str(response), '-o', destination], cache)
                        if result['status'] == 0:
                            result['symbol'] = symbol(destination)
                            result['needed'] = needed(destination)
                            result['exit'] = run([destination])['status']
                            assert result['exit'] == 7, result
                        elif label == 'candidate':
                            assert not destination.exists() or destination.read_bytes() == old, result
                        else:
                            assert not destination.exists(), result
                        row[label] = result
                    a, b, c = [row[k] for k in ['reference', 'candidate', 'fresh']]
                    row['matches'] = ((a['status'] == 0) == (b['status'] == 0) == (c['status'] == 0)
                                      and (a['status'] != 0 or a['symbol'] == b.get('symbol') == c.get('symbol')))
                    if b['status'] == c['status'] == 0:
                        row['matches'] &= image.read_bytes() == (work / 'fresh').read_bytes()
                    retained.append(row)
    mismatches = sum(row.get('matches') is False for row in rows + retained)
    (out / 'results.json').write_text(json.dumps({'rows': rows, 'retained': retained, 'mismatches': mismatches}, indent=2) + '\n')
    print(f'{len(rows)} DSO definition pairs, {len(retained)} retained edits, {mismatches} mismatches')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
