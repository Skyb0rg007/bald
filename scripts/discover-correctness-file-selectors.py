#!/usr/bin/env python3
"""Retain complete-link filename-selector discoveries, not repair assertions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld

ASM = b'.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'


def run(argv, cwd):
    argv = [os.fsencode(a) for a in argv]
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=30,
                       env=dict(os.environ, BALD_CACHE='off'))
    return dict(argv_hex=[a.hex() for a in argv], status=p.returncode,
                stdout_hex=p.stdout.hex(), stderr_hex=p.stderr.hex())


def sections(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    off = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, off+i*size) for i in range(count)]
    h = headers[names]
    strings = data[h[4]:h[4]+h[5]]
    result = []
    for h in headers:
        name = strings[h[0]:].split(b'\0')[0]
        if name in (b'.chosen', b'.text'):
            result.append(dict(name=name.decode(), address=h[3], size=h[5],
                               bytes_hex=data[h[4]:h[4]+h[5]].hex()))
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--script-inputs', action='store_true')
    ap.add_argument('--campaign', choices=['bytes', 'sort'], required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    lld = reference_lld('ld.lld')
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-file-selectors-') as tmp:
        work = Path(tmp)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(bald)
        (work / 'entry.s').write_bytes(ASM)
        compile_record = run(['clang', '-c', 'entry.s', '-o', 'entry.o'], work)
        assert compile_record['status'] == 0, compile_record
        names = [b'a.o', b'a\xff.o', b'a\xc3.o', b'a\xef\xbf\xbd.o', 'aé.o'.encode()]
        if args.campaign == 'sort':
            names = [b'a.o']
        for name in names:
            (work / os.fsdecode(name)).write_bytes((work / 'entry.o').read_bytes())
            kinds = ['exact', 'exclude', 'sort'] if args.campaign == 'bytes' else [
                'SORT', 'SORT_BY_NAME', 'SORT_BY_ALIGNMENT', 'SORT_BY_INIT_PRIORITY', 'SORT_NONE', 'exact',
                'unquoted:SORT', 'unquoted:SORT_BY_NAME', 'unquoted:SORT_NONE', 'unquoted:exact']
            for kind in kinds:
                quoted = name if kind.startswith('unquoted:') else b'"' + name + b'"'
                form = kind.removeprefix('unquoted:')
                if form == 'exact':
                    selector = quoted + b'(.text)'
                elif form == 'exclude':
                    selector = b'*(EXCLUDE_FILE(' + quoted + b') .text)'
                else:
                    wrapper = 'SORT_BY_NAME' if form == 'sort' else form
                    selector = wrapper.encode() + b'(' + quoted + b')(.text)'
                text = (b'INPUT(\"' + name + b'\")\n' if args.script_inputs else b'') + b'SECTIONS { . = 0x400000; .chosen : { '+selector+b' } .text : { *(.text) } }\n'
                for route in ['direct', 'include']:
                    (work / 'body.ld').write_bytes(text)
                    script = text if route == 'direct' else b'INCLUDE body.ld\n'
                    (work / 'layout.ld').write_bytes(script)
                    for dialect, ref in [('gnu', '/usr/bin/ld'), ('lld', lld)]:
                        row = dict(name_hex=name.hex(), kind=kind, route=route,
                                   dialect=dialect, script_hex=script.hex(), body_hex=text.hex())
                        for label, linker in [('candidate', work / ('ld' if dialect == 'gnu' else 'ld.lld')),
                                              ('reference', ref)]:
                            out = work / 'out'
                            out.unlink(missing_ok=True)
                            r = run([linker, '-T', 'layout.ld', *([] if args.script_inputs else [name]), '-e', '_start', '-o', 'out'], work)
                            r['published'] = out.exists()
                            if r['status'] == 0:
                                data = out.read_bytes()
                                r['sha256'] = hashlib.sha256(data).hexdigest()
                                r['sections'] = sections(data)
                                r['execution'] = run([out], work)
                                assert r['execution']['status'] == 7, r
                                assert sum(s['size'] for s in r['sections']) == 12, r
                                expected = '.text' if kind == 'exclude' else '.chosen'
                                assert any(s['name'] == expected and s['bytes_hex'] == 'b83c000000bf070000000f05'
                                           for s in r['sections']), r
                            else:
                                assert not r['published'], r
                            row[label] = r
                        row['acceptance_mismatch'] = (row['candidate']['status'] == 0) != (row['reference']['status'] == 0)
                        rows.append(row)
    report = dict(source=run(['git', 'rev-parse', 'HEAD'], Path.cwd()),
                  candidate_sha256=hashlib.sha256(bald.read_bytes()).hexdigest(),
                  references={str(p): dict(sha256=hashlib.sha256(Path(p).read_bytes()).hexdigest(),
                                           version=run([p, '--version'], Path.cwd()))
                              for p in ['/usr/bin/ld', lld]},
                  assembly_hex=ASM.hex(), compile=compile_record, input_route='script' if args.script_inputs else 'argv', rows=rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(pairs=len(rows), mismatches=sum(r['acceptance_mismatch'] for r in rows),
                         executions=sum('execution' in r[k] for r in rows for k in ['candidate', 'reference']))))


if __name__ == '__main__':
    main()
