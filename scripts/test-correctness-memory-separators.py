#!/usr/bin/env python3
"""F310-R1 reference/fresh/retained qualification (stdlib only)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def text_section(path):
    data = path.read_bytes()
    bits = data[4]
    if bits == 2:
        offset = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        fmt = '<IIQQQQIIQQ'
    else:
        offset = struct.unpack_from('<I', data, 32)[0]
        size, count, names = struct.unpack_from('<HHH', data, 46)
        fmt = '<IIIIIIIIII'
    headers = [struct.unpack_from(fmt, data, offset + i * size) for i in range(count)]
    strings = headers[names]
    strings = data[strings[4]:strings[4] + strings[5]]
    for header in headers:
        end = strings.index(0, header[0])
        if strings[header[0]:end] == b'.text':
            return dict(address=header[3], size=header[5],
                        bytes=data[header[4]:header[4] + header[5]].hex())
    raise AssertionError('missing .text')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--lld', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--build-source', help='Revision used to build supplied candidate')
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    rows = []

    def run(command, cache='off'):
        result = subprocess.run(list(map(str, command)), cwd=work, capture_output=True,
                                env={**os.environ, 'BALD_CACHE': cache}, timeout=30)
        return dict(command=list(map(str, command)), status=result.returncode,
                    stderr=result.stderr.decode(errors='backslashreplace'))

    binaries = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.resolve()}
    bald = args.bald.resolve()
    candidates = {}
    for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        directory = work / mode
        directory.mkdir(exist_ok=True)
        link = directory / name
        link.unlink(missing_ok=True)
        link.symlink_to(bald)
        candidates[mode] = link
    region = 'ram : ORIGIN = 0x400000, LENGTH = 0x10000'
    second = 'other : ORIGIN = 0x800000, LENGTH = 0x10000'
    cases = {'empty': '', 'one': region, 'adjacent': region + ' /* gap */ ' + second,
             'comma-between': region + ' , /* gap */ ' + second,
             'include-empty': 'INCLUDE empty-regions.ld',
             'include-one': 'INCLUDE regions.ld',
             'include-nested': 'INCLUDE nested-regions.ld',
             'include-comma-before-empty': region + ', INCLUDE empty-regions.ld',
             'include-comma-after-empty': 'INCLUDE empty-regions.ld , ' + region,
             'include-comma-after-one': 'INCLUDE regions.ld , ' + second,
             'include-trailing-comma': 'INCLUDE regions.ld ,',
             'include-double-comma': 'INCLUDE regions.ld ,, ' + second,
             'include-semicolon': 'INCLUDE regions.ld ; ' + second,
             'include-file-trailing-comma': 'INCLUDE bad-regions.ld ' + second}
    controls = {'empty', 'one', 'adjacent', 'include-empty', 'include-one', 'include-nested'}
    gnu_comma = {'comma-between', 'include-comma-before-empty',
                 'include-comma-after-empty', 'include-comma-after-one'}
    for token in [';', ',']:
        for name, body in [('empty', token), ('leading', token + region),
                           ('trailing', region + token),
                           ('between', region + token + token + second)]:
            cases[token + name] = body
    for bits in [32, 64]:
        assembly = ('.globl _start\n.text\n_start: mov $7,%ebx; mov $1,%eax; int $0x80\n'
                    if bits == 32 else
                    '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n')
        (work / 'start.s').write_text(assembly)
        assert run(['as', '--' + str(bits), 'start.s', '-o', 'start.o'])['status'] == 0
        for mode, reference in binaries.items():
            for partial in [False, True]:
                for route in ['direct', 'include', 'positional']:
                    for name, body in cases.items():
                        text = ('ENTRY(_start) MEMORY { ' + body + ' } SECTIONS { '
                                '. = 0x400000; .text : { *(.text) } ' +
                                ('>ram' if 'ram :' in body else '') +
                                ' /DISCARD/ : { *(.data) *(.bss) } }\n')
                        # LLD -r ignores nonzero output VMAs. Use a zero
                        # origin to isolate grammar from that separate policy.
                        address = '0' if partial else '0x400000'
                        text = text.replace('0x400000', address)
                        include_region = region.replace('ram :', 'ram (rwx) :').replace('0x400000', address)
                        includes = {'regions.ld': include_region, 'empty-regions.ld': '',
                                    'nested-regions.ld': 'INCLUDE regions.ld',
                                    'bad-regions.ld': include_region + ','}
                        for filename, content in includes.items():
                            (work / filename).write_text(content)
                        (work / 'body.ld').write_text(text)
                        (work / 'outer.ld').write_text('INCLUDE body.ld\n')
                        script = 'outer.ld' if route == 'include' else 'body.ld'
                        common = ['-m', 'elf_i386' if bits == 32 else 'elf_x86_64']
                        if partial:
                            common += ['-r']
                        common += ([script] if route == 'positional' else ['-T', script])
                        if route == 'positional':
                            # Bound this grammar check independently of GNU's
                            # default-script augmentation address policy.
                            common += ['--section-start=.text=' + address]
                        common += ['start.o']
                        accepted = name in controls or (name in gnu_comma and mode == 'gnu')
                        facts = []
                        for label, binary, cache in [('reference', reference, 'off'),
                                                     ('fresh', candidates[mode], 'off'),
                                                     ('retained', candidates[mode], str(work / 'cache'))]:
                            output = work / (label + '.out')
                            output.unlink(missing_ok=True)
                            record = run([binary, *common, '-o', output], cache)
                            record.update(bits=bits, mode=mode, partial=partial, route=route,
                                          case=name, tool=label, script=text, assembly=assembly, includes=includes)
                            assert (record['status'] == 0) == accepted, record
                            assert output.exists() == accepted, record
                            if accepted:
                                record['text'] = text_section(output)
                                record['sha256'] = hashlib.sha256(output.read_bytes()).hexdigest()
                                facts.append(record['text'])
                                if bits == 64 and not partial:
                                    record['exit'] = run([output])['status']
                                    assert record['exit'] == 7, record
                            else:
                                assert record['stderr'], record
                            rows.append(record)
                        if facts:
                            assert all(fact == facts[0] for fact in facts), (mode, route, partial, name, facts)
                            assert rows[-1]['sha256'] == rows[-2]['sha256'], rows[-3:]
    result = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  build_source=args.build_source,
                  tools={str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in [bald, *binaries.values()]}, rows=rows)
    (work / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(comparisons=len(rows)//3, native_executions=sum(r.get('exit') == 7 for r in rows),
                          rejected=sum(r['status'] != 0 for r in rows))))


if __name__ == '__main__':
    main()
