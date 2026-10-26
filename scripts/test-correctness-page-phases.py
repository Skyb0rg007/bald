#!/usr/bin/env python3
"""Check GNU F304 option order, positional scripts, TYPE and retained page edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, cache=False):
    environment = dict(os.environ)
    if cache:
        environment.pop('BALD_CACHE', None)
    else:
        environment['BALD_CACHE'] = '0'
    result = subprocess.run(list(map(str, command)), capture_output=True,
                            env=environment, timeout=60)
    return {'command': list(map(str, command)), 'rc': result.returncode,
            'stderr': result.stderr.decode(errors='replace')}


def probe(path):
    data = path.read_bytes()
    start = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, start + i * stride)
               for i in range(count)]
    header = headers[strings]
    names = data[header[4]:header[4] + header[5]]
    for header in headers:
        if names[header[0]:].split(b'\0', 1)[0] == b'.probe':
            return {'type': header[1], 'address': header[3],
                    'bytes': data[header[4]:header[4] + header[5]].hex()}
    raise AssertionError('missing .probe')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    binary = arguments.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-page-phases-') as directory:
        root = Path(directory)
        (root / 'ld').symlink_to(binary)
        (root / 'entry.s').write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        assert run(['as', root / 'entry.s', '-o', root / 'entry.o'])['rc'] == 0
        for consumer in ['body', 'trailer', 'type']:
            for constant, option in [('MAXPAGESIZE', 'max-page-size'),
                                     ('COMMONPAGESIZE', 'common-page-size')]:
                for positional in [False, True]:
                    for before in [False, True]:
                        for include in [False, True]:
                            expression = f'CONSTANT({constant})'
                            fill = f'FILL({expression})' if consumer == 'body' else ''
                            trailer = f'= {expression}' if consumer == 'trailer' else ''
                            attribute = f'(TYPE = 0x70000000 + {expression})' if consumer == 'type' else ''
                            text = (f'SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} '
                                    f'.probe 0x420000 {attribute} : {{ BYTE(1) {fill} . += 8; BYTE(2) }} {trailer} }}')
                            (root / 'inner.ld').write_text(text)
                            script = root / 'inner.ld'
                            if include:
                                script = root / 'layout.ld'
                                script.write_text(f'INCLUDE "{root / "inner.ld"}"\n')
                            row = {'consumer': consumer, 'constant': constant,
                                   'positional': positional, 'options_before_script': before,
                                   'include': include, 'edits': []}
                            retained = root / f'retained-{len(rows)}'
                            for value in [8192, 16384, 8192]:
                                options = ['-z', f'{option}={value}']
                                scripts = [script] if positional else ['-T', script]
                                arguments_order = options + scripts if before else scripts + options
                                records = {}
                                for name, linker, cache in [('reference', '/usr/bin/ld', False),
                                                            ('fresh', root / 'ld', False),
                                                            ('retained', root / 'ld', True)]:
                                    out = retained if cache else root / name
                                    if not cache:
                                        out.unlink(missing_ok=True)
                                    record = run([linker, *(['--no-fork'] if name != 'reference' else []), *arguments_order, root / 'entry.o', '-o', out], cache)
                                    if record['rc'] == 0:
                                        record['probe'] = probe(out)
                                        record['native_rc'] = run([out])['rc']
                                    records[name] = record
                                row['edits'].append({'option_value': value, **records})
                                assert all(record['rc'] == 0 and record['native_rc'] == 7 for record in records.values()), row
                                assert records['reference']['probe'] == records['fresh']['probe'] == records['retained']['probe'], row
                                assert (root / 'fresh').read_bytes() == retained.read_bytes(), row
                            rows.append(row)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps({'candidate': str(binary),
        'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(), 'cases': len(rows),
        'links': len(rows) * 9, 'rows': rows}, indent=2) + '\n')
    print(f'{len(rows)} page-phase cases, {len(rows) * 9} links passed')


if __name__ == '__main__':
    main()
