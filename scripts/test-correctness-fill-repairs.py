#!/usr/bin/env python3
"""Reference-check fill bytes and retained edits in final and partial ELF links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld


def run(command, cache=False):
    environment = dict(os.environ)
    if not cache:
        environment['BALD_CACHE'] = '0'
    else:
        environment.pop('BALD_CACHE', None)
    result = subprocess.run(list(map(str, command)), capture_output=True,
                            env=environment, timeout=60)
    return {'command': list(map(str, command)), 'rc': result.returncode,
            'stderr': result.stderr.decode(errors='replace')}


def data_section(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    names_header = headers[strings]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    for header in headers:
        if names[header[0]:].split(b'\0', 1)[0] == b'.data':
            return {'type': header[1], 'address': header[3], 'size': header[5],
                    'bytes': data[header[4]:header[4] + header[5]].hex()}
    raise AssertionError('missing .data')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    candidate = arguments.bald.resolve()
    rows = []
    layout_splits = []
    with tempfile.TemporaryDirectory(prefix='bald-fill-repairs-') as directory:
        root = Path(directory)
        for driver in ['ld', 'ld.lld']:
            (root / driver).symlink_to(candidate)
        (root / 'entry.s').write_text('.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        assert run(['as', root / 'entry.s', '-o', root / 'entry.o'])['rc'] == 0
        for lld in [False, True]:
            reference = reference_lld('ld.lld') if lld else '/usr/bin/ld'
            driver = root / ('ld.lld' if lld else 'ld')
            expressions = ['ABSOLUTE(0x0012345678)' if not lld else 'ABSOLUTE(0x1234)',
                           'ALIGN(17,16)', 'ORIGIN(R)', 'LENGTH(R)',
                           'CONSTANT(MAXPAGESIZE)', '0x1234']
            for partial in [False, True]:
                for trailer in [False, True]:
                    for expression in expressions:
                        row = {'lld': lld, 'partial': partial, 'trailer': trailer,
                               'expression': expression, 'edits': []}
                        for output in ['retained', 'retained.bald-cache']:
                            import shutil
                            path = root / output
                            if path.is_dir():
                                shutil.rmtree(path)
                            else:
                                path.unlink(missing_ok=True)
                        for edit, value in enumerate([expression, '0x5678', expression]):
                            fill = '' if trailer else f'FILL({value})'
                            tail = f'= {value}' if trailer else ''
                            script = (f'MEMORY {{ R : ORIGIN = 0x400000, LENGTH = 65536 }} '
                                      f'SECTIONS {{ .text : {{ *(.text) }} > R '
                                      f'.data 0x401000 : {{ BYTE(1) {fill} . += 12; BYTE(2) }} > R {tail} /DISCARD/ : {{ *(.bss) }} }}')
                            (root / 'included.ld').write_text(script)
                            (root / 'layout.ld').write_text(f'INCLUDE "{root / "included.ld"}"\n')
                            records = {}
                            for name, linker, cache in [('reference', reference, False),
                                                        ('fresh', driver, False),
                                                        ('retained', driver, True)]:
                                out = root / name
                                if not cache:
                                    out.unlink(missing_ok=True)
                                command = [linker, *(['--no-fork'] if name != 'reference' else []), '-z', 'max-page-size=8192']
                                if partial:
                                    command += ['-r']
                                command += ['-T', root / 'layout.ld', root / 'entry.o', '-o', out]
                                record = run(command, cache)
                                record['output_exists'] = out.exists()
                                if record['rc'] == 0:
                                    record['data'] = data_section(out)
                                    if not partial:
                                        record['native_rc'] = run([out])['rc']
                                        assert record['native_rc'] == 7, record
                                records[name] = record
                            row['edits'].append({'value': value, **records})
                            assert records['reference']['rc'] == records['fresh']['rc'] == records['retained']['rc'] == 0, row
                            assert records['fresh']['data'] == records['retained']['data'], row
                            if partial:
                                if records['reference']['data']['address'] != records['fresh']['data']['address']:
                                    assert lld and records['reference']['data']['address'] == 0 and records['fresh']['data']['address'] == 0x401000, row
                                    layout_splits.append({'case': len(rows), 'edit': edit, 'reference_address': records['reference']['data']['address'], 'candidate_address': records['fresh']['data']['address']})
                                assert {k:v for k,v in records['reference']['data'].items() if k != 'address'} == {k:v for k,v in records['fresh']['data'].items() if k != 'address'}, row
                            else:
                                assert records['reference']['data'] == records['fresh']['data'], row
                            assert (root / 'fresh').read_bytes() == (root / 'retained').read_bytes(), row
                        rows.append(row)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps({'candidate': str(candidate),
        'sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
        'cases': len(rows), 'links': len(rows) * 9, 'rows': rows, 'partial_address_splits': layout_splits}, indent=2) + '\n')
    print(f'{len(rows)} fill cases, {len(rows) * 9} fresh/retained/reference links passed; {len(layout_splits)} partial address splits retained')


if __name__ == '__main__':
    main()
