#!/usr/bin/env python3
"""Complete and retained ELF links for F305/F184-R1/F301/F309."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld


def run(argv, cwd, cache='0'):
    environment = {**os.environ, 'BALD_CACHE': cache}
    if cache is None:
        environment.pop('BALD_CACHE')
    process = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True,
                             env=environment, timeout=60)
    return {'command': list(map(str, argv)), 'status': process.returncode,
            'stderr': process.stderr.decode(errors='replace')}


def types(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    return [struct.unpack_from('<I', data, offset + index * size)[0]
            for index in range(count)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-directive-repairs-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        assert run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)['status'] == 0
        (work / 'blob.bin').write_bytes(b'raw\0data')
        (work / 'empty.s').write_text('.section .data\n.byte 1\n')
        assert run(['clang', '-c', 'empty.s', '-o', 'empty.o'], work)['status'] == 0
        layout = 'SECTIONS { . = 0x400000; .text : { *(.text) } .data : ALIGN(0x1000) { *(.data) } }'
        directives = ['OUTPUT_FORMAT("elf64-x86-64")',
                      'OUTPUT_FORMAT("elf64-x86-64","elf64-x86-64","elf64-x86-64")',
                      'OUTPUT_FORMAT("elf64-x86-64","elf64-x86-64")',
                      'OUTPUT_FORMAT("elf64-x86-64",)',
                      'OUTPUT_FORMAT("elf64-x86-64",,"elf64-x86-64")',
                      'OUTPUT_FORMAT("elf64-x86-64" "elf64-x86-64")',
                      'OUTPUT_FORMAT(elf64-x86-64,elf64-x86-64,elf64-x86-64)',
                      'OUTPUT_FORMAT("elf64-x86-64,elf64-x86-64,elf64-x86-64")',
                      'OUTPUT_FORMAT(elf64-x86-64 , elf64-x86-64 , elf64-x86-64)',
                      'TARGET(elfgarbage)', 'TARGET(garbage)', 'TARGET(default)', 'TARGET(elf64-x86-64)',
                      'TARGET(binary) INPUT(blob.bin) TARGET(elf64-x86-64)',
                      'TARGET(elfgarbage) INPUT(empty.o)',
                      'TARGET(elfgarbage) TARGET(elf64-x86-64) INPUT(empty.o)',
                      'TARGET(elfgarbage) INPUT(empty.o) TARGET(elf64-x86-64)',
                      'OVERWRITE_SECTIONS { .extra : { BYTE(1) } }',
                      'LD_FEATURE("SANE_EXPR")', 'FORCE_COMMON_ALLOCATION',
                      'FORCE_GROUP_ALLOCATION', 'ENTRY(_start)']
        for mode in ['gnu', 'lld']:
            for route in ['explicit', 'positional', 'include']:
                for directive in directives:
                    (work / 'child.ld').write_text(directive)
                    (work / 'layout.ld').write_text((directive if route != 'include' else 'INCLUDE child.ld') + '\n' + layout)
                    flags = ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                    row = {'mode': mode, 'route': route, 'directive': directive}
                    for name, linker in [('reference', '/usr/bin/ld' if mode == 'gnu' else reference_lld('ld.lld')),
                                         ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        image = work / name
                        image.unlink(missing_ok=True)
                        record = run([linker, *flags, 'entry.o', '-o', image], work)
                        record['published'] = image.exists()
                        if record['status'] == 0:
                            record['native_exit'] = run([image], work)['status']
                            assert record['native_exit'] == 7, row
                        else:
                            assert not image.exists(), row
                        row[name] = record
                    assert (row['reference']['status'] == 0) == (row['candidate']['status'] == 0), row
                    rows.append(row)
        # Script and INCLUDE edits reuse the output/cache; each step must agree
        # byte-for-byte with a cache-disabled fresh link after the same edit.
        for mode in ['gnu', 'lld']:
            driver = work / ('ld' if mode == 'gnu' else 'ld.lld')
            (work / 'layout.ld').write_text('INCLUDE child.ld\n' + layout)
            for index, directive in enumerate(['OUTPUT_FORMAT("elf64-x86-64")',
                                                'TARGET(elf64-x86-64)', 'ENTRY(_start)',
                                                'OUTPUT_FORMAT("elf64-x86-64")']):
                (work / 'child.ld').write_text(directive)
                retained = run([driver, '-T', 'layout.ld', 'entry.o', '-o', 'retained'], work, None)
                fresh = run([driver, '-T', 'layout.ld', 'entry.o', '-o', 'fresh'], work)
                assert retained['status'] == fresh['status'] == 0
                assert (work / 'retained').read_bytes() == (work / 'fresh').read_bytes()
                assert run([work / 'retained'], work)['status'] == 7
                rows.append({'retained_mode': mode, 'step': index, 'retained': retained, 'fresh': fresh})
        driver = work / 'ld'
        for expression in ['foo', '(foo)', '(1 +)', '(PT_LOAD + 0)', '1 + PT_LOAD',
                           '.', '(.)', 'SIZEOF_HEADERS', 'ALIGN(1)', 'ALIGNOF(.absent)',
                           '(0 ? . : 1)', '(1 || .)', '(0 && .)', 'ALIGN(1,1)']:
            (work / 'layout.ld').write_text(f'foo = 1; PHDRS {{ text {expression} FLAGS(5); }} SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} :text }}')
            row = {'phdr_phase': expression}
            for name, linker in [('reference', '/usr/bin/ld'), ('candidate', driver)]:
                image = work / name
                image.unlink(missing_ok=True)
                record = run([linker, '-T', 'layout.ld', 'entry.o', '-o', image], work)
                record['published'] = image.exists()
                if record['status'] == 0:
                    record['types'] = types(image)
                    if record['types'] == [1]:
                        assert run([image], work)['status'] == 7
                else:
                    assert not image.exists()
                row[name] = record
            assert (row['reference']['status'] == 0) == (row['candidate']['status'] == 0), row
            assert row['reference'].get('types') == row['candidate'].get('types'), row
            rows.append(row)
        for expression, expected in [('PT_LOAD', 1), ('(1 + 0)', 1), ('010', 8),
                                     ('(010 + 1)', 9), ('010K', 8192), ('0x100000001', 1),
                                     ('-1', 0xffffffff), ('PT_LOAD', 1)]:
            (work / 'layout.ld').write_text(f'PHDRS {{ text {expression} FLAGS(5); }} SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} :text }}')
            retained = run([driver, '-T', 'layout.ld', 'entry.o', '-o', 'phdr-retained'], work, None)
            fresh = run([driver, '-T', 'layout.ld', 'entry.o', '-o', 'phdr-fresh'], work)
            reference = run(['/usr/bin/ld', '-T', 'layout.ld', 'entry.o', '-o', 'phdr-reference'], work)
            assert retained['status'] == fresh['status'] == reference['status'] == 0
            assert (work / 'phdr-retained').read_bytes() == (work / 'phdr-fresh').read_bytes()
            assert types(work / 'phdr-retained') == types(work / 'phdr-reference') == [expected]
            if expected == 1:
                assert run([work / 'phdr-retained'], work)['status'] == 7
            rows.append({'retained_phdr': expression, 'type': expected, 'retained': retained, 'fresh': fresh, 'reference': reference})
    report = {'bald_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(), 'rows': rows}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} complete-link comparisons and retained steps pass')


if __name__ == '__main__':
    main()
