#!/usr/bin/env python3
"""Check partial script addresses, load addresses and section-relative symbols."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    binary, lld, work = args.bald.resolve(), args.lld.resolve(), args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    rows, diagnostics = [], []

    def run(cmd, cache='off'):
        p = subprocess.run(list(map(str, cmd)), cwd=work, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': str(cache)}, timeout=60)
        return dict(command=list(map(str, cmd)), status=p.returncode,
                    stderr=p.stderr.decode(errors='backslashreplace'))

    def snapshot(path):
        data = path.read_bytes()
        assert data[:6] == b'\x7fELF\x02\x01'
        offset = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
        strings = headers[names]
        strings = data[strings[4]:strings[4] + strings[5]]
        names = [strings[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
        sections = {name: [h[3], h[5], h[8], data[h[4]:h[4] + h[5]].hex()]
                    for name, h in zip(names, headers) if name in ('.one', '.two', '.after')}
        symbols = {}
        for h in headers:
            if h[1] != 2:
                continue
            table = headers[h[6]]
            strings = data[table[4]:table[4] + table[5]]
            for at in range(h[4], h[4] + h[5], h[9]):
                st_name, info, other, section, value, length = struct.unpack_from('<IBBHQQ', data, at)
                name = strings[st_name:].split(b'\0', 1)[0].decode()
                if name in ('a', 'b', 'c', 'd', 'e', 'one', 'two', 'after', 'dot'):
                    symbols[name] = [value, names[section] if section < len(names) else section]
        return dict(sections=sections, symbols=symbols)

    (work / 'entry.s').write_text('''.text
.globl _start
_start: .byte 0x90
.section .first,"a"
.balign 8
.byte 1,2,3
.section .second,"a"
.balign 8
.byte 4,5
.section .note.GNU-stack,"",@progbits
''')
    assert run(['as', 'entry.s', '-o', 'entry.o'])['status'] == 0
    for frontend, reference in [('gnu', ['/usr/bin/ld']), ('lld', [lld, '-flavor', 'gnu'])]:
        tool = work / ('ld' if frontend == 'gnu' else 'ld.lld')
        tool.unlink(missing_ok=True)
        tool.symlink_to(binary)
        for overlay in [False, True]:
            for at in ['', 'AT(0x600001)']:
                for route in ['direct', 'include']:
                    for address in [0x500001, 0x500011, 0x500001]:
                        if overlay:
                            body = f'OVERLAY {address:#x} : {at} {{ .one {{ *(.first) one = .; }} .two {{ *(.second) two = .; }} }}'
                        else:
                            body = f'.one {address:#x} : {at} {{ *(.first) one = .; }} .two : {{ *(.second) two = .; }}'
                        text = ('SECTIONS { .text 0x400001 : { *(.text) dot = .; } ' + body +
                                ' .after : { BYTE(3); after = .; } a = LOADADDR(.one); b = LOADADDR(.two); '
                                'c = LOADADDR(.after); d = ADDR(.one); e = ADDR(.two); }')
                        (work / 'body.ld').write_text(text)
                        (work / 'include.ld').write_text('INCLUDE body.ld\n')
                        script = 'include.ld' if route == 'include' else 'body.ld'
                        results = []
                        for label, cmd in [('reference', reference), ('candidate', [tool])]:
                            image = work / label
                            if label == 'reference':
                                image.unlink(missing_ok=True)
                            options = ['-r', '-T', script, 'entry.o', '-o', image]
                            result = run([*cmd, *options], work / 'cache' if label == 'candidate' else 'off')
                            assert result['status'] == 0, result
                            result.update(frontend=frontend, overlay=overlay, at=at,
                                          route=route, address=address, snapshot=snapshot(image))
                            if label == 'candidate':
                                fresh = run([tool, '-r', '-T', script, 'entry.o', '-o', 'fresh'])
                                assert fresh['status'] == 0, fresh
                                assert image.read_bytes() == (work / 'fresh').read_bytes(), result
                            results.append(result)
                        rows.append(results)
                        assert results[0]['snapshot'] == results[1]['snapshot'], results
        for expression in ['missing', '1/0']:
            (work / 'body.ld').write_text('SECTIONS { .one 0x500000 : AT(' + expression + ') { BYTE(1) } }')
            for route in ['direct', 'include']:
                script = 'include.ld' if route == 'include' else 'body.ld'
                pair = []
                for label, command in [('reference', reference), ('candidate', [tool])]:
                    image = work / ('invalid-' + label)
                    image.unlink(missing_ok=True)
                    result = run([*command, '-r', '-T', script, 'entry.o', '-o', image])
                    result.update(frontend=frontend, expression=expression, route=route)
                    assert result['status'] != 0 and not image.exists(), result
                    assert 'panicked' not in result['stderr'], result
                    pair.append(result)
                diagnostics.append(pair)
    (work / 'results.json').write_text(json.dumps(dict(binary=str(binary),
        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), rows=rows, diagnostics=diagnostics), indent=2))
    print(len(rows), 'partial script address/load-address/symbol pairs +', len(diagnostics), 'AT diagnostic pairs pass')


if __name__ == '__main__':
    main()
