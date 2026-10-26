#!/usr/bin/env python3
"""F184 first-format semantics across repeated, INCLUDE, -T and nested INPUT routes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def header(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    return dict(elf_class=data[4], endian=data[5], type=struct.unpack_from('<H', data, 16)[0],
                machine=struct.unpack_from('<H', data, 18)[0])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    candidate = a.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': a.lld.absolute()}
    rows = []
    good = b'OUTPUT_FORMAT(elf64-x86-64)'
    bad = b'OUTPUT_FORMAT(garbage)'
    comma = b'OUTPUT_FORMAT("bad,name,elf64-x86-64")'
    raw = b'OUTPUT_FORMAT("raw-\xff")'
    generic = b'OUTPUT_FORMAT(elf64-little)'
    triple = b'OUTPUT_FORMAT(elf64-x86-64 , "raw-\xff" , elf64-little)'
    cases = [('good', good, []), ('bad', bad, []),
             ('good-bad', good + bad, []), ('bad-good', bad + good, []),
             ('good-comma', good + comma, []), ('comma-good', comma + good, []),
             ('good-raw', good + raw, []), ('raw-good', raw + good, []),
             ('good-generic', good + generic, []), ('generic-good', generic + good, []),
             ('generic-bad', generic + bad, []), ('triple-default', triple, []),
             ('triple-little', triple, ['-EL']), ('triple-invalid-big', triple, ['-EB']),
             ('later-arity-error', good + b'OUTPUT_FORMAT()', []),
             ('later-uniform-invalid', good + b'OUTPUT_FORMAT(a , a , a)', [])]
    with tempfile.TemporaryDirectory(prefix='format-encounters-') as directory:
        work = Path(directory)
        (work / 'entry.s').write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        subprocess.run(['as', 'entry.s', '-o', 'entry.o'], cwd=work, check=True)

        def run(command, cache='off'):
            command = list(map(str, command))
            r = subprocess.run(command, cwd=work, capture_output=True, timeout=60,
                               env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=command, status=r.returncode,
                        stderr=r.stderr.decode(errors='backslashreplace'))

        drivers = {}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            drivers[mode] = work / name
            drivers[mode].symlink_to(candidate)

        def compare(condition, row, reason):
            if not condition:
                row.setdefault('discrepancies', []).append(reason)
                assert a.audit, (reason, row)

        def pair(mode, partial, label, files, options, extra=()):
            layout = b'SECTIONS { . = ' + (b'0' if partial else b'0x400000') + b'; .text : { *(.text) } }'
            files = {**files, 'layout.ld': layout}
            for name, data in files.items():
                (work / name).write_bytes(data)
            row = dict(mode=mode, partial=partial, label=label,
                       files_hex={name: data.hex() for name, data in files.items()},
                       object_sha256=digest(work / 'entry.o'))
            retained = work / ('retained-' + mode + '-' + str(partial))
            before = digest(retained) if retained.exists() else None
            for kind, tool in [('reference', refs[mode]), ('fresh', drivers[mode]), ('retained', drivers[mode])]:
                image = retained if kind == 'retained' else work / kind
                if kind != 'retained':
                    image.unlink(missing_ok=True)
                flags = ['--no-fork', '--threads=1'] if kind != 'reference' else ['--threads=1'] if mode == 'lld' else []
                result = run([tool, *flags, *extra, *(['-r'] if partial else []),
                              *options, 'entry.o', '-o', image],
                             str(work / 'cache') if kind == 'retained' else 'off')
                result['published'] = image.exists()
                if result['status'] == 0:
                    result['elf'] = header(image)
                    result['sha256'] = digest(image)
                    if not partial and result['elf']['machine'] == 62:
                        result['native_exit'] = run([image])['status']
                        assert result['native_exit'] == 7, row
                    if kind == 'retained':
                        compare(result['sha256'] == row['fresh'].get('sha256'), row, 'retained/fresh bytes')
                else:
                    assert result['stderr'], (row, result)
                    if kind == 'retained':
                        after = digest(image) if image.exists() else None
                        compare(after is None or after == before, row, 'failed retained publication')
                        result.update(previous_sha256=before, rejected_sha256=after)
                    else:
                        assert not image.exists(), (row, result)
                row[kind] = result
            accepted = row['reference']['status'] == 0
            compare(all((row[k]['status'] == 0) == accepted for k in ['fresh', 'retained']), row, 'acceptance')
            if accepted and row['fresh']['status'] == 0:
                compare(row['reference']['elf'] == row['fresh']['elf'], row, 'ELF target header')
            rows.append(row)

        for mode in refs:
            for partial in [False, True]:
                for route in ['explicit', 'include', 'positional']:
                    for label, body, flags in cases:
                        files = {'body.ld': body, 'include.ld': b'INCLUDE body.ld'}
                        option = ['body.ld'] if route == 'positional' else ['-T', 'include.ld' if route == 'include' else 'body.ld']
                        pair(mode, partial, route + '-' + label, files, [*option, '-T', 'layout.ld'], flags)
                for first, second in [(bad, good), (good, bad), (comma, good), (good, comma), (raw, good), (good, raw)]:
                    for order in [['first.ld', '-T', 'second.ld'], ['-T', 'first.ld', 'second.ld'],
                                  ['-T', 'first.ld', '-T', 'second.ld'], ['first.ld', 'second.ld']]:
                        pair(mode, partial, 'mixed-' + str(order), {'first.ld': first, 'second.ld': second},
                             [*order, '-T', 'layout.ld'])
                for explicit in [False, True]:
                    for has_sections in [False, True]:
                        for before_format in [False, True]:
                            for outer, inner in [(bad, good), (good, bad)]:
                                statement = b'INPUT(inner.ld)'
                                body = statement + outer if before_format else outer + statement
                                files = {'inner.ld': inner}
                                if has_sections:
                                    body += b'SECTIONS { . = ' + (b'0' if partial else b'0x400000') + b'; .text : { *(.text) } }'
                                    options = []
                                else:
                                    options = ['-T', 'layout.ld']
                                files['outer.ld'] = body
                                options += ['-T', 'outer.ld'] if explicit else ['outer.ld']
                                pair(mode, partial, f'nested-{explicit}-{has_sections}-{before_format}', files, options)
        report = dict(source=a.source, candidate_sha256=digest(candidate), comparisons=len(rows),
                      discrepancies=sum(bool(row.get('discrepancies')) for row in rows),
                      references={mode: dict(path=str(tool), sha256=digest(tool)) for mode, tool in refs.items()}, rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} format encounter comparisons; {report["discrepancies"]} discrepancies')


if __name__ == '__main__':
    main()
