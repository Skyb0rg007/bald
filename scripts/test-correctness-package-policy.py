#!/usr/bin/env python3
"""Package metadata repair matrix; compare exact payload excluding classified note padding."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

p = argparse.ArgumentParser()
p.add_argument('--bald', type=Path, required=True)
p.add_argument('--lld', type=Path, required=True)
p.add_argument('--family', choices=['gnu', 'lld'], required=True)
p.add_argument('--work-dir', type=Path, required=True)
p.add_argument('--evidence', type=Path, required=True)
a = p.parse_args()
a.bald = a.bald.absolute()
a.lld = a.lld.absolute()
a.work_dir = a.work_dir.absolute()
a.work_dir.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0')

def run(cmd):
    r = subprocess.run(list(map(str, cmd)), env=env, capture_output=True, timeout=60)
    return {'command': list(map(str, cmd)), 'status': r.returncode,
            'stdout': r.stdout.decode(errors='replace'), 'stderr': r.stderr.decode(errors='replace')}

def note(path):
    b = path.read_bytes()
    off = struct.unpack_from('<Q', b, 40)[0]
    stride, count, names = struct.unpack_from('<HHH', b, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', b, off + i*stride) for i in range(count)]
    strings = rows[names]
    strings = b[strings[4]:strings[4]+strings[5]]
    for row in rows:
        if strings[row[0]:].split(b'\0', 1)[0] == b'.note.package':
            data = b[row[4]:row[4]+row[5]]
            namesz, descsz, typ = struct.unpack_from('<III', data)
            start = 12 + ((namesz+3) & ~3)
            return {'type': typ, 'name_hex': data[12:12+namesz].hex(),
                    'descriptor_hex': data[start:start+descsz].hex()}
    return None

source = a.work_dir/'start.s'
source.write_text('.globl _start\n_start: mov $60,%eax; mov $37,%edi; syscall\n')
obj = a.work_dir/'start.o'
assembled = run(['clang', '-c', source, '-o', obj])
assert assembled['status'] == 0, assembled
candidate = a.work_dir/('ld.bfd' if a.family == 'gnu' else 'ld.lld')
candidate.symlink_to(a.bald) if not candidate.exists() else None
reference = 'ld' if a.family == 'gnu' else str(a.lld)
if a.family == 'gnu':
    probes = [('high', r'{"x":"\ud800"}'), ('low', r'{"x":"\udc00"}'),
              ('bad-pair', r'{"x":"\ud800\u0041"}'), ('nul-value', r'{"x":"\u0000"}'),
              ('nul-key', r'{"\u0000":1}'), ('real-overflow', '{"x":1e9999}'),
              ('integer-overflow', '{"x":9223372036854775808}'),
              ('negative-overflow', '{"x":-9223372036854775809}')]
else:
    probes = [('opaque', 'build=release'), ('trailing-comma', '[1,]'),
              ('missing-value', '{"x":}'), ('leading-zero', '01'),
              ('invalid-escape', r'{"x":"\q"}'), ('trailing-text', '{}tail'),
              ('unclosed', '{')]
controls = [('object', '{"x":1}'), ('array', '[1,true,null]'),
            ('unicode-pair', r'{"x":"\ud800\udc00"}'), ('unicode-text', '{"x":"café"}'),
            ('underflow', '{"x":1e-9999}'), ('int-max', '{"x":9223372036854775807}')]
if a.family == 'lld':
    # Isolate acceptance from the separately recorded descriptor-size defect.
    controls = [(name, text + ' ' * ((3-len(text.encode())) % 4)) for name, text in controls]
if a.family == 'padding':
    cases = [('spaces-'+str(i), '{"x":1}' + ' '*i) for i in range(8)]
    probes = [(name, text) for name, text in cases if (len(text.encode())+1) % 4]
    controls = [(name, text) for name, text in cases if not (len(text.encode())+1) % 4]
rows = []
for kind, cases in [('probe', probes), ('control', controls)]:
    for name, text in cases:
        for mode in (['plain', 'replace', 'fatal'] if a.family == 'gnu' else ['plain', 'replace']):
            options = (['--package-metadata={"old":true}'] if mode == 'replace' else [])
            options += ['--package-metadata='+text]
            if mode == 'fatal':
                options += ['--fatal-warnings']
            results = []
            for label, linker in [('reference', reference), ('candidate', candidate)]:
                output = a.work_dir/f'{name}-{mode}-{label}'
                output.unlink(missing_ok=True)
                r = run([linker, *options, obj, '-o', output])
                r['published'] = output.exists()
                if r['status'] == 0:
                    r['note'] = note(output)
                    r['execution'] = run([output])['status']
                    assert r['execution'] == 37, r
                results.append(r)
            def signature(r):
                note = r.get('note')
                if note:
                    note = dict(note)
                    # Retain the separately classified descriptor-padding split;
                    # policy compares the exact NUL-terminated payload bytes.
                    raw = bytes.fromhex(note['descriptor_hex'])
                    note['descriptor_hex'] = raw.split(b'\0', 1)[0].hex()
                return (r['status'] == 0, note, r.get('execution'))
            mismatch = signature(results[0]) != signature(results[1])
            assert not mismatch, (name, mode, results)
            rows.append({'case': name, 'kind': kind, 'mode': mode, 'metadata': text,
                         'mismatch': mismatch, 'results': results})
# Reuse one output across metadata edits and restoration, and compare exact
# bytes with a fresh link. Invalid GNU input clears an earlier valid request.
retained = []
for payload in ['{"old":true}', probes[0][1], '{"old":true}']:
    options = ['--package-metadata={"earlier":true}', '--package-metadata='+payload]
    output = a.work_dir/'retained'
    env['BALD_CACHE'] = str(a.work_dir/'retained-cache')
    reused = run([candidate, '--incremental', *options, obj, '-o', output])
    env['BALD_CACHE'] = 'off'
    fresh_output = a.work_dir/'fresh'
    fresh = run([candidate, '--incremental', *options, obj, '-o', fresh_output])
    assert reused['status'] == fresh['status'] == 0, (reused, fresh)
    assert output.read_bytes() == fresh_output.read_bytes(), payload
    assert run([output])['status'] == 37
    retained.append({'metadata': payload, 'reused': reused, 'fresh': fresh,
                     'sha256': hashlib.sha256(output.read_bytes()).hexdigest()})
evidence = {'source': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
            'candidate_sha256': hashlib.sha256(a.bald.read_bytes()).hexdigest(),
            'reference_version': run([reference, '--version']), 'assembler': assembled,
            'family': a.family, 'rows': rows, 'retained': retained,
            'mismatches': sum(r['mismatch'] for r in rows),
            'controls': sum(not r['mismatch'] for r in rows)}
a.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
print(a.family, evidence['mismatches'], 'mismatches;', evidence['controls'], 'controls')
