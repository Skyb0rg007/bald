#!/usr/bin/env python3
"""Verify ELF script symbol byte identities and retained/fresh restoration."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from reference_lld import reference_lld


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env=os.environ.copy())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode(path):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, off + i * stride) for i in range(count)]
    h = headers[strings]
    names = b[h[4]:h[4] + h[5]]
    sections = {}
    symbols = {}
    for h in headers:
        name = names[h[0]:].split(b'\0', 1)[0]
        sections[name.hex()] = {'size': h[5], 'data': b[h[4]:h[4] + h[5]].hex()}
        if h[1] != 2:
            continue
        s = headers[h[6]]
        strings = b[s[4]:s[4] + s[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            n, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', b, pos)
            name = strings[n:].split(b'\0', 1)[0]
            symbols[name.hex()] = {'value': value, 'section_index': index}
    return sections, symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--keep-going', action='store_true')
    parser.add_argument('--source-commit', help='revision used to build --bald')
    parser.set_defaults(family='symbols')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    candidates = {}
    for flavor, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        candidates[flavor] = out / name
        candidates[flavor].unlink(missing_ok=True)
        candidates[flavor].symlink_to(bald)
    rows = []
    routes = ['output', 'input', 'sizeof', 'addr'] if args.family == 'sections' else [
        'assignment', 'provide', 'defined', 'entry', 'extern']
    for suffix in [b'\xff', b'\xc3', b'ascii', 'é'.encode(), '�'.encode()]:
        raw = suffix in [b'\xff', b'\xc3']
        section = b'.input_' + suffix
        symbol = b'function_' + suffix
        made = b'made_' + suffix
        qsec, qsym, qmade = [b'"' + n + b'"' for n in [section, symbol, made]]
        for route in routes:
            case = out / f'case-{len(rows):03d}'
            case.mkdir(exist_ok=True)
            asm = (b'.global _start\n.global ' + qsym + b'\n.text\n_start:\n' + qsym +
                   b':\nmov $60,%eax\nmov $7,%edi\nsyscall\n.section ' + qsec + b',"a"\n.byte 99\n')
            source, obj, script = [case / n for n in ['entry.s', 'entry.o', 'layout.ld']]
            source.write_bytes(asm)
            compile_command = ['as', '-o', obj, source]
            compiled = run(compile_command)
            assert compiled.returncode == 0, compiled.stderr
            pre = b''
            body = b'.text : { *(.text) } . = ALIGN(0x1000); '
            post = b''
            if route == 'output':
                body += qsec + b' : { *(.input_*) }'
            elif route == 'input':
                body += b'.selected : { *(' + qsec + b') }'
            elif route in ['sizeof', 'addr']:
                body += qsec + b' : { *(.input_*) }'
                post = b'chosen = ' + (b'SIZEOF' if route == 'sizeof' else b'ADDR') + b'(' + qsec + b');'
            elif route == 'assignment':
                post = qmade + b' = 17; chosen = ' + qmade + b';'
            elif route == 'provide':
                post = b'PROVIDE(' + qmade + b' = 17); chosen = ' + qmade + b';'
            elif route == 'defined':
                post = b'chosen = DEFINED(' + qsym + b');'
            elif route == 'entry':
                pre = b'ENTRY(' + qsym + b')'
            elif route == 'extern':
                pre = b'EXTERN(' + qsym + b')'
            if args.family == 'symbols':
                body += b'.payload : { *(.input_*) }'
            script.write_bytes(pre + b' SECTIONS { . = 0x400000; ' + body + post + b' }\n')
            results = {}
            for flavor in references:
                pair = {}
                for label, linker in [('reference', references[flavor]), ('candidate', candidates[flavor])]:
                    image = case / f'{flavor}-{label}'
                    image.unlink(missing_ok=True)
                    command = [linker, '-T', script, obj, '-o', image]
                    linked = run(command)
                    record = {'command': list(map(str, command)), 'returncode': linked.returncode,
                              'stderr': linked.stderr.decode(errors='replace'), 'output_exists': image.exists()}
                    try:
                        if linked.returncode == 0:
                            sections, symbols = decode(image)
                            record.update(sha256=digest(image), exit=run([image]).returncode,
                                          entry=struct.unpack_from('<Q', image.read_bytes(), 24)[0])
                            assert record['exit'] == 7, record
                            expected_section = section if route in ['output', 'sizeof', 'addr'] else b'.selected'
                            if args.family == 'sections':
                                selected = sections.get(expected_section.hex())
                                assert selected and selected['data'] == '63', (route, selected)
                                record['selected_section_hex'] = expected_section.hex()
                                record['selected_data'] = selected['data']
                            for name in [symbol, made, b'chosen']:
                                if name.hex() in symbols:
                                    record.setdefault('symbols', {})[name.hex()] = symbols[name.hex()]
                            if route == 'entry':
                                assert record['entry'] == symbols[symbol.hex()]['value']
                            if route in ['assignment', 'provide', 'defined', 'sizeof']:
                                expected = 17 if route in ['assignment', 'provide'] else 1
                                assert symbols[b'chosen'.hex()]['value'] == expected
                        else:
                            assert not image.exists(), record
                        if label == 'candidate' and linked.returncode == 0:
                            original_script = script.read_bytes()
                            original_image = image.read_bytes()
                            script.write_bytes(original_script + b' extra_script_symbol = 31;\n')
                            assert run(command).returncode == 0
                            edited = image.read_bytes()
                            fresh = case / f'{flavor}-fresh'
                            assert run([*command[:-1], fresh]).returncode == 0
                            assert fresh.read_bytes() == edited
                            script.write_bytes(original_script)
                            assert run(command).returncode == 0
                            assert image.read_bytes() == original_image
                            record['retained_edit_restore'] = True
                    except (AssertionError, KeyError, ValueError) as error:
                        record['validation_error'] = repr(error)
                        if not args.keep_going:
                            raise
                    pair[label] = record
                assert pair['reference']['returncode'] == 0, pair
                expected = {k:v['value'] for k,v in pair['reference'].get('symbols', {}).items()}
                actual = {k:v['value'] for k,v in pair['candidate'].get('symbols', {}).items()}
                pair['mismatch'] = (pair['candidate']['returncode'] != 0 or
                                    'validation_error' in pair['candidate'] or expected != actual)
                if not args.keep_going:
                    assert not pair['mismatch'], pair
                results[flavor] = pair
            rows.append({'route': route, 'suffix_hex': suffix.hex(), 'mismatch': any(pair['mismatch'] for pair in results.values()),
                         'compile_command': list(map(str, compile_command)), 'script_hex': script.read_bytes().hex(),
                         'results': results})
    metadata = {'source_commit': args.source_commit or run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'checkout_commit': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'family': args.family, 'candidate_sha256': digest(bald),
                'reproducer_sha256': digest(Path(__file__)), 'references': {
                    k: {'path': str(v.resolve()), 'sha256': digest(v),
                        'version': run([v, '--version']).stdout.decode().splitlines()[0]}
                    for k,v in references.items()}, 'cases': rows}
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    mismatches = sum(pair['mismatch'] for row in rows for pair in row['results'].values())
    print(f'{2 * len(rows)} pairs: {mismatches} discrepancies, {2 * len(rows) - mismatches} controls')
    if mismatches:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
