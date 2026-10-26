#!/usr/bin/env python3
"""Assert F105-R1/R2 and F313-R3 against GNU and pinned LLD, including warm edits."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    binary, lld, work = args.bald.resolve(), args.lld.resolve(), args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    rows = []

    def run(command, cache='off'):
        command = list(command)
        tool = Path(command[0]).resolve()
        if tool == binary:
            command[1:1] = ['--no-fork', '--threads=1']
        elif tool == lld:
            at = 3 if list(map(str, command[1:3])) == ['-flavor', 'gnu'] else 1
            command[at:at] = ['--threads=1']
        result = subprocess.run(list(map(str, command)), cwd=work,
                                env={**os.environ, 'BALD_CACHE': str(cache)},
                                capture_output=True, timeout=60)
        return dict(command=list(map(str, command)), status=result.returncode,
                    stderr=result.stderr.decode(errors='backslashreplace'))

    def sections(image):
        data = image.read_bytes()
        assert data[:6] == b'\x7fELF\x02\x01'
        offset = struct.unpack_from('<Q', data, 40)[0]
        size, count, names = struct.unpack_from('<HHH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size)
                   for i in range(count)]
        strings = headers[names]
        strings = data[strings[4]:strings[4] + strings[5]]
        return {strings[h[0]:].split(b'\0', 1)[0].decode(): data[h[4]:h[4] + h[5]].hex()
                for h in headers if strings[h[0]:].split(b'\0', 1)[0] in (b'.data', b'.rest')}

    # This historical matrix independently checks every byte and executes its
    # first-byte consumer. Fail explicitly if any former discrepancy remains.
    discovered = work / 'original-sort-matrix'
    command = [sys.executable, Path(__file__).resolve().parent / 'results/correctness-nested-sort-2026-10-26/reproduce.py',
               '--bald', binary, '--lld', lld, '--work', discovered]
    replay = subprocess.run(list(map(str, command)), cwd=Path(__file__).resolve().parent.parent,
                            capture_output=True, timeout=180)
    (work / 'original-sort.log').write_bytes(replay.stdout + replay.stderr)
    assert replay.returncode == 0, replay.stderr.decode(errors='backslashreplace')
    with gzip.open(discovered / 'matrix.json.gz', 'rt') as stream:
        matrix = json.load(stream)
    assert all(row['classification'] == 'match' for row in matrix['rows']), [
        row for row in matrix['rows'] if row['classification'] != 'match']

    (work / 'start.s').write_text('''.global _start
.text
_start: movzbl head(%rip), %edi; mov $60, %eax; syscall
.section .data.b,"aw"
.balign 4
.byte 2
.section .note.GNU-stack,"",@progbits
''')
    (work / 'more.s').write_text('''.section .data.a,"aw"
.balign 4
.byte 1
.section .data.c,"aw"
.balign 4
.byte 3
.section .data.b,"aw"
.balign 4
.byte 4
.section .data.0,"aw"
.byte 8
.section .data.70000,"aw"
.byte 9
.section .note.GNU-stack,"",@progbits
''')
    for name in ['start', 'more']:
        result = run(['as', f'{name}.s', '-o', f'{name}.o'])
        assert result['status'] == 0, result

    expressions = ['.data.*', 'REVERSE(.data.*)', 'SORT_BY_NAME(.data.*)',
                   'SORT_BY_INIT_PRIORITY(.data.*)',
                   'REVERSE(SORT_BY_INIT_PRIORITY(.data.*))',
                   'SORT_BY_INIT_PRIORITY(REVERSE(.data.*))',
                   'SORT_BY_NAME(REVERSE(.data.*))', 'REVERSE(SORT_BY_NAME(.data.*))',
                   'REVERSE(SORT_BY_ALIGNMENT(.data.*))',
                   'SORT_BY_ALIGNMENT(REVERSE(.data.*))',
                   'SORT_BY_NAME(SORT_BY_INIT_PRIORITY(.data.*))',
                   'SORT_BY_INIT_PRIORITY(SORT_BY_NAME(.data.*))',
                   'SORT_NONE(SORT_BY_NAME(.data.*))',
                   'SORT_BY_NAME(SORT_BY_ALIGNMENT(REVERSE(.data.*)))',
                   'SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(REVERSE(.data.*)))',
                   'SORT_BY_NAME(SORT_BY_NAME(REVERSE(.data.*)))',
                   'SORT_BY_ALIGNMENT(SORT_BY_NAME(REVERSE(.data.*)))']
    base = 'ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } .data 0x401000 : { head = .; %s } .rest : { *(.data.*) } }'

    for frontend, reference in [('gnu', ['/usr/bin/ld']), ('lld', [str(lld), '-flavor', 'gnu'])]:
        driver = work / ('ld' if frontend == 'gnu' else 'ld.lld')
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)

        def pair(label, body, route='direct', partial=False, flags=(), retained=False):
            script = work / 'body.ld'
            script.write_text(base % body)
            path = script
            if route == 'include':
                path = work / 'include.ld'
                path.write_text('INCLUDE body.ld\n')
            options = [*(['-r'] if partial else []), *flags, '-T', path,
                       'start.o', 'more.o']
            results = []
            for tool, command in [('reference', reference), ('candidate', [driver])]:
                image = work / (f'{frontend}-warm' if retained and tool == 'candidate' else f'{frontend}-{tool}')
                old = image.read_bytes() if image.exists() else None
                if not retained or tool == 'reference':
                    image.unlink(missing_ok=True)
                result = run([*command, *options, '-o', image],
                             work / f'{frontend}-cache' if retained and tool == 'candidate' else 'off')
                result.update(label=label, frontend=frontend, route=route,
                              partial=partial, retained=retained, tool=tool)
                if result['status'] == 0:
                    result['sections'] = sections(image)
                    if not partial:
                        result['exit'] = run([image])['status']
                        expected = bytes.fromhex(result['sections']['.data'])[0]
                        assert result['exit'] == expected, result
                    if retained and tool == 'candidate':
                        fresh = work / 'fresh'
                        fresh.unlink(missing_ok=True)
                        new = run([driver, *options, '-o', fresh])
                        assert new['status'] == 0, new
                        assert image.read_bytes() == fresh.read_bytes(), result
                else:
                    assert not image.exists() or retained and image.read_bytes() == old, result
                results.append(result)
                rows.append(result)
            ref, candidate = results
            assert (ref['status'] == 0) == (candidate['status'] == 0), results
            if ref['status'] == 0:
                assert ref['sections'] == candidate['sections'], results
                assert ref.get('exit') == candidate.get('exit'), results

        for expr in expressions:
            for route in ['direct', 'include']:
                for partial in [False, True]:
                    for keep in [False, True]:
                        body = f'*({expr})'
                        if keep:
                            body = f'KEEP({body})'
                        pair(expr + ('-keep' if keep else ''), body, route, partial)
            pair(expr + '-default-name', f'*({expr})', flags=['--sort-section=name'])
            pair(expr + '-default-alignment', f'*({expr})', flags=['--sort-section=alignment'])
        for body in ['*(INPUT_SECTION_FLAGS(SHF_WRITE) .data.*)',
                     '*(.data.a INPUT_SECTION_FLAGS(!SHF_WRITE) .data.*)',
                     '*(.data.* INPUT_SECTION_FLAGS(SHF_WRITE))',
                     'KEEP(*(.data.* INPUT_SECTION_FLAGS(SHF_WRITE)))',
                     'INPUT_SECTION_FLAGS(SHF_WRITE) *(.data.*)',
                     'KEEP(INPUT_SECTION_FLAGS(SHF_WRITE) *(.data.*))',
                     '*(.data.*)']:
            for route in ['direct', 'include']:
                for partial in [False, True]:
                    pair('filter-' + body, body, route, partial)
        for body in ['*(SORT_BY_NAME(.data.*))', '*(REVERSE(.data.*))',
                     '*(SORT_BY_NAME(REVERSE(.data.*)))',
                     '*(.data.* INPUT_SECTION_FLAGS(SHF_WRITE))',
                     'KEEP(INPUT_SECTION_FLAGS(SHF_WRITE) *(.data.*))',
                     '*(SORT_BY_NAME(.data.*))']:
            pair('warm-edit-' + body, body, 'include', retained=True)

    result = dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  original_pairs=len(matrix['rows']) // 2, pairs=len(rows) // 2, rows=rows)
    with gzip.open(work / 'qualification.json.gz', 'wt') as stream:
        json.dump(result, stream, indent=2)
    print(f"{result['original_pairs']} original + {result['pairs']} expanded pairs pass")


if __name__ == '__main__':
    main()
