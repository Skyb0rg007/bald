#!/usr/bin/env python3
"""Qualify native selector identities against decoys and fresh/retained outputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld

BALD_BINARY = None

ENTRY = b'.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'


def run(argv, cwd, cache='off'):
    argv = [os.fsencode(a) for a in argv]
    tool = Path(os.fsdecode(argv[0]))
    if BALD_BINARY is not None and tool.resolve() == BALD_BINARY:
        argv[1:1] = [b'--no-fork', b'--threads=1']
    elif tool.name in ['ld.lld', 'rust-lld']:
        argv[1:1] = [b'--threads=1']
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=40,
                       env=dict(os.environ, BALD_CACHE=cache))
    record = dict(argv_hex=[a.hex() for a in argv], status=p.returncode,
                  stderr_hex=p.stderr.hex())
    assert p.returncode == 0, record
    return record


def selected(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + n * size) for n in range(count)]
    h = headers[names]
    strings = data[h[4]:h[4] + h[5]]
    return {strings[h[0]:].split(b'\0')[0].decode(): data[h[4]:h[4] + h[5]].hex()
            for h in headers if strings[h[0]:].split(b'\0')[0] in [b'.chosen', b'.other']}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--reference-only', action='store_true')
    ap.add_argument('--routes', default='direct,include,positional')
    ap.add_argument('--script-inputs', action='store_true', help='Supply native paths through INPUT; retain argv as a separate unqualified boundary')
    args = ap.parse_args()
    global BALD_BINARY
    bald = args.bald.resolve()
    BALD_BINARY = None if args.reference_only else bald
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-file-selector-repair-') as tmp:
        work = Path(tmp)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(bald)
        (work / 'entry.s').write_bytes(ENTRY)
        run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        raw_names = [b'raw-\xff.o', b'raw-\xc3.o', 'raw-�.o'.encode()]
        for name, byte in zip(raw_names, [0x11, 0x22, 0x33]):
            (work / 'tag.s').write_text(f'.section .tag,"a"\n.byte {byte}\n')
            run(['clang', '-c', 'tag.s', '-o', name], work)
        for archive, member in [(b'lib-\xff.a', raw_names[0]), ('lib-�.a'.encode(), raw_names[2])]:
            run(['ar', 'cr', archive, member], work)
        run(['ar', 'crT', b'libt-\xff.a', raw_names[1]], work)
        cases = [
            ('exact', b'"raw-\xff.o"(.tag)', '11', raw_names),
            ('exclude-inner', b'*(EXCLUDE_FILE("raw-\xff.o") .tag)', '2233', raw_names),
            ('exclude-outer', b'EXCLUDE_FILE("raw-\xff.o") *(.tag)', '2233', raw_names),
            ('raw-glob', b'"raw-\xff*"(.tag)', '11', raw_names),
            ('archive-member', b'"lib-\xff.a:raw-\xff.o"(.tag)', '11',
             [b'--whole-archive', b'lib-\xff.a', 'lib-�.a'.encode(), b'--no-whole-archive']),
            ('archive-exclusion', b'*(EXCLUDE_FILE("lib-\xff.a:*") .tag)', '33',
             [b'--whole-archive', b'lib-\xff.a', 'lib-�.a'.encode(), b'--no-whole-archive']),
            ('thin-archive-member', b'"libt-\xff.a:raw-\xc3.o"(.tag)', '22',
             [b'--whole-archive', b'libt-\xff.a', 'lib-�.a'.encode(), b'--no-whole-archive']),
            ('sort-by-bytes', b'SORT_BY_NAME("raw-*.o")(.tag)', '223311', raw_names),
        ]
        for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', reference_lld('ld.lld'))]:
            for label, selector, expected, inputs in cases:
                if dialect == 'lld' and label.startswith('sort'):
                    continue
                dialect_expected = expected
                if dialect == 'lld':
                    dialect_expected = {'exclude-outer': '112233', 'raw-glob': None,
                                        'archive-exclusion': '1133'}.get(label, expected)
                for route in args.routes.split(','):
                    body = b'SECTIONS { . = 0x400000; .text : { *(.text) } .chosen 0x500000 : { '+selector+b' } .other 0x501000 : { *(.tag) } }\n'
                    script_files = [os.fsencode(a) for a in inputs if not os.fsencode(a).startswith(b'--')]
                    whole = b'--whole-archive' in inputs
                    if args.script_inputs:
                        body = b'INPUT(' + b' '.join(b'"'+a+b'"' for a in script_files) + b')\n' + body
                    (work / 'body.ld').write_bytes(body)
                    (work / 'layout.ld').write_bytes(b'INCLUDE body.ld\n' if route == 'include' else body)
                    flags = ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                    row = dict(dialect=dialect, case=label, route=route, script_hex=body.hex())
                    for linker_label, linker in [('reference', reference), ('candidate', reference if args.reference_only else work / ('ld' if dialect == 'gnu' else 'ld.lld'))]:
                        out = work / linker_label
                        argv = [linker, *(['--whole-archive'] if args.script_inputs and whole else []),
                                *flags, *(['--no-whole-archive'] if args.script_inputs and whole else []),
                                'entry.o', *([] if args.script_inputs else inputs), '-e', '_start', '-o', out]
                        row[linker_label] = run(argv, work)
                        row[linker_label]['sections'] = selected(out)
                        if not (args.script_inputs and route == 'positional'):
                            assert row[linker_label]['sections'].get('.chosen') == dialect_expected, row
                        if linker_label == 'candidate':
                            assert row[linker_label]['sections'] == row['reference']['sections'], row
                        execution = subprocess.run([out], timeout=10)
                        assert execution.returncode == 7, row
                        row[linker_label]['execution'] = execution.returncode
                        if linker_label == 'candidate' and not args.reference_only:
                            for generation, cache in [('retained-cold', str(work / 'cache')), ('retained-warm', str(work / 'cache'))]:
                                run(argv, work, cache)
                                assert selected(out) == row[linker_label]['sections'], row
                                assert subprocess.run([out], timeout=10).returncode == 7
                            (work / 'cache').unlink(missing_ok=True)
                    rows.append(row)
        # A native name found only through -L is loaded and retargeted as bytes.
        (work / 'libdir').mkdir()
        (work / 'libdir' / os.fsdecode(raw_names[0])).write_bytes((work / os.fsdecode(raw_names[0])).read_bytes())
        (work / os.fsdecode(raw_names[0])).unlink()
        body = b'SECTIONS { . = 0x400000; .text : { *(.text) } .chosen 0x500000 : { "raw-\xff.o"(.tag) } }\n'
        (work / 'layout.ld').write_bytes(body)
        for label, linker in [('reference', '/usr/bin/ld'), ('candidate', '/usr/bin/ld' if args.reference_only else work / 'ld')]:
            run([linker, '-Llibdir', '-T', 'layout.ld', 'entry.o', '-e', '_start', '-o', label], work)
            assert selected(work / label)['.chosen'] == '11'
        # Relocated code reads the selected byte while filename/script edits
        # reuse the same output and cache; this makes selection observable.
        (work / 'entry-read.s').write_bytes(b'.globl _start\n.text\n_start: movzbl chosen_begin(%rip),%edi; mov $60,%eax; syscall\n')
        run(['clang', '-c', 'entry-read.s', '-o', 'entry-read.o'], work)
        # Same retained output/cache, changed filename identity and script bytes.
        out = work / 'edited'
        for name, expected in [(raw_names[1], '22'), (raw_names[2], '33'), (raw_names[1], '22')]:
            body = b'SECTIONS { . = 0x400000; .text : { *(.text) } .chosen 0x500000 : { chosen_begin = .; "'+name+b'"(.tag) } .other 0x501000 : { *(.tag) } }'
            if args.script_inputs:
                body = b'INPUT(\"'+raw_names[1]+b'\" \"'+raw_names[2]+b'\")\n' + body
            (work / 'layout.ld').write_bytes(body)
            argv = ['/usr/bin/ld' if args.reference_only else work / 'ld', '-T', 'layout.ld', 'entry-read.o', *([] if args.script_inputs else [raw_names[1], raw_names[2]]), '-e', '_start', '-o', out]
            run(argv, work, str(work / 'edit-cache'))
            assert selected(out)['.chosen'] == expected
            assert subprocess.run([out], timeout=10).returncode == int(expected, 16)
            fresh = work / 'fresh'
            run([*argv[:-1], fresh], work)
            assert selected(out) == selected(fresh)
            oracle = work / 'oracle'
            run(['/usr/bin/ld', *argv[1:-1], oracle], work)
            assert selected(out) == selected(oracle)
            assert subprocess.run([oracle], timeout=10).returncode == int(expected, 16)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(candidate_sha256=hashlib.sha256(bald.read_bytes()).hexdigest(),
                                           pairs=len(rows), input_route='script' if args.script_inputs else 'argv', rows=rows), indent=2)+'\n')
    print(f'{len(rows)} native selector reference pairs and retained/edited controls pass')


if __name__ == '__main__':
    main()
