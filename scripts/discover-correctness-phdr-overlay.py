#!/usr/bin/env python3
"""Complete-link differential discovery; output includes exact fixtures and headers."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def run(cmd, cwd):
    r = subprocess.run(list(map(str, cmd)), cwd=cwd, capture_output=True, timeout=30)
    return dict(command=list(map(str, cmd)), status=r.returncode,
                stdout=r.stdout.decode('utf-8', 'backslashreplace'),
                stderr=r.stderr.decode('utf-8', 'backslashreplace'))


def headers(b):
    off = struct.unpack_from('<Q', b, 32)[0]
    size, count = struct.unpack_from('<HH', b, 54)
    names = ['type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz', 'memsz', 'align']
    return [dict(zip(names, struct.unpack_from('<IIQQQQQQ', b, off + i*size)))
            for i in range(count)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--lld', type=Path, required=True)
    ap.add_argument('--family', choices=['phdr', 'overlay'], required=True)
    ap.add_argument('--work', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    p = a.work.resolve()
    p.mkdir(parents=True, exist_ok=True)
    os.environ['BALD_CACHE'] = 'off'
    tools = {'bald': a.bald.resolve(), 'gnu': Path('/usr/bin/ld'), 'lld': a.lld.resolve()}
    frontends = {}
    for frontend, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        d = p / ('bald-' + frontend)
        d.mkdir(exist_ok=True)
        link = d / name
        link.unlink(missing_ok=True)
        link.symlink_to(tools['bald'])
        frontends[frontend] = link
    assembly = '.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
    if a.family == 'overlay':
        assembly += '.section .ov,"a"\n.byte 42\n'
    (p/'start.s').write_text(assembly)
    assembled = run(['/usr/bin/as', 'start.s', '-o', 'start.o'], p)
    assert assembled['status'] == 0, assembled
    code = bytes.fromhex('b83c000000bf070000000f05')
    cases = {}
    if a.family == 'phdr':
        for name, flags in [('flags-first-rx', 'FLAGS(5) FLAGS(4)'),
                            ('flags-first-r', 'FLAGS(4) FLAGS(5)'),
                            ('flags-identical', 'FLAGS(5) FLAGS(5)'),
                            ('flags-single-rx', 'FLAGS(5)'),
                            ('flags-single-r', 'FLAGS(4)')]:
            cases[name] = ('PHDRS { text PT_LOAD '+flags+'; }\n'
                           'SECTIONS { . = 0x400000; .text : { *(.text) } :text }\n')
        for name, at in [('at-first-low', 'AT(0x800000) AT(0x900000)'),
                         ('at-first-high', 'AT(0x900000) AT(0x800000)'),
                         ('at-identical', 'AT(0x800000) AT(0x800000)'),
                         ('at-single', 'AT(0x800000)')]:
            cases[name] = ('PHDRS { text PT_LOAD FLAGS(5); aux PT_NULL FLAGS(5) '+at+'; }\n'
                           'SECTIONS { . = 0x400000; .text : { *(.text) } :text :aux }\n')
    else:
        options = {
            'plain': '', 'nocrossrefs': 'NOCROSSREFS',
            'at': 'AT(0x800000)', 'subalign': 'SUBALIGN(16)',
            'at-subalign': 'AT(0x800000) SUBALIGN(16)',
            'nocross-at': 'NOCROSSREFS AT(0x800000)',
            'at-nocross': 'AT(0x800000) NOCROSSREFS',
            'repeat-nocross': 'NOCROSSREFS NOCROSSREFS',
            'repeat-at': 'AT(0x800000) AT(0x900000)',
            'repeat-at-identical': 'AT(0x800000) AT(0x800000)',
            'repeat-subalign': 'SUBALIGN(1) SUBALIGN(16)',
            'repeat-subalign-identical': 'SUBALIGN(16) SUBALIGN(16)',
            'subalign-at': 'SUBALIGN(16) AT(0x800000)',
        }
        for name, opt in options.items():
            cases[name] = ('SECTIONS { . = 0x400000; .text : { *(.text) } '
                           'OVERLAY 0x500000 : '+opt+' { .ov { *(.ov) } } }\n')
    rows = []
    for name, script in cases.items():
        (p/(name+'.ld')).write_text(script)
        (p/(name+'-include.ld')).write_text('INCLUDE '+name+'.ld\n')
        for route in ['direct', 'include']:
            script_path = name + ('-include' if route == 'include' else '') + '.ld'
            for frontend in ['gnu', 'lld']:
                for kind in ['reference', 'bald']:
                    out = p / f'{name}-{route}-{frontend}-{kind}.out'
                    out.unlink(missing_ok=True)
                    tool = tools[frontend] if kind == 'reference' else frontends[frontend]
                    cmd = [tool] + (['-flavor', 'gnu'] if frontend == 'lld' and kind == 'reference' else [])
                    result = run(cmd + ['-T', script_path, 'start.o', '-o', out], p)
                    result.update(case=name, route=route, frontend=frontend, tool=kind, published=out.exists())
                    if result['status'] == 0:
                        b = out.read_bytes()
                        result.update(sha256=hashlib.sha256(b).hexdigest(), headers=headers(b))
                        entry = struct.unpack_from('<Q', b, 24)[0]
                        h = next(h for h in result['headers'] if h['type'] == 1 and h['vaddr'] <= entry < h['vaddr']+h['filesz'])
                        off = h['offset'] + entry-h['vaddr']
                        result['entry_bytes'] = b[off:off+len(code)].hex()
                        assert b[off:off+len(code)] == code, result
                        result['execution'] = run([out], p)
                        result['readelf'] = run(['readelf', '-h', '-lW', '-SW', out], p)
                    else:
                        assert not out.exists(), result
                    rows.append(result)
    pairs = []
    for i in range(0, len(rows), 2):
        ref, bald = rows[i:i+2]
        if a.family == 'phdr':
            field = 'flags' if ref['case'].startswith('flags-') else 'paddr'
            index = 0 if field == 'flags' else 1
            same = (ref['status'] == bald['status'] and
                    ref.get('headers', [{}])[index].get(field) == bald.get('headers', [{}])[index].get(field) and
                    ref.get('execution', {}).get('status') == bald.get('execution', {}).get('status'))
        else:
            same = ref['status'] == bald['status']
        pairs.append(dict(case=ref['case'], route=ref['route'], frontend=ref['frontend'], match=same,
                          reference_status=ref['status'], bald_status=bald['status'],
                          reference_exit=ref.get('execution', {}).get('status'), bald_exit=bald.get('execution', {}).get('status')))
    report = dict(source=source, family=a.family, tools={k:dict(path=str(v), sha256=hashlib.sha256(v.read_bytes()).hexdigest(), version=run([v, '--version'], p)) for k,v in tools.items()},
                  assembly=assembly, assembled=assembled, scripts=cases, rows=rows, pairs=pairs)
    with gzip.open(a.output, 'wt') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    for pair in pairs:
        print(pair)
    print('pairs', len(pairs), 'mismatches', sum(not x['match'] for x in pairs))


if __name__ == '__main__':
    main()
