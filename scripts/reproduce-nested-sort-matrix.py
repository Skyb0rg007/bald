#!/usr/bin/env python3
"""Reference nested-sort grammar and byte order; requires clang and readelf."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ap = argparse.ArgumentParser()
ap.add_argument('--bald', required=True, type=Path)
ap.add_argument('--lld', required=True, type=Path)
ap.add_argument('--work', required=True, type=Path)
a = ap.parse_args()
p = a.work.resolve()
p.mkdir(parents=True, exist_ok=True)
os.environ['BALD_CACHE'] = 'off'
bald, lld = str(a.bald.resolve()), str(a.lld.resolve())

def run(cmd):
    cmd = list(cmd)
    tool = str(Path(cmd[0]).resolve())
    if tool == bald:
        cmd[1:1] = ['--no-fork', '--threads=1']
    elif tool == lld:
        at = 3 if list(map(str, cmd[1:3])) == ['-flavor', 'gnu'] else 1
        cmd[at:at] = ['--threads=1']
    r = subprocess.run(list(map(str, cmd)), cwd=p, capture_output=True, timeout=30)
    return dict(command=list(map(str, cmd)), status=r.returncode,
                stdout=r.stdout.decode(errors='backslashreplace'),
                stderr=r.stderr.decode(errors='backslashreplace'))

def payload(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    strings = sections[names]
    strings = data[strings[4]:strings[4] + strings[5]]
    for s in sections:
        if strings[s[0]:].split(b'\0', 1)[0] == b'.data':
            return data[s[4]:s[4] + s[5]].hex()
    raise AssertionError('missing .data')

assembly = '''.globl _start
.text
_start:
 movzbl head(%rip),%edi
 mov $60,%eax
 syscall
.section .data.b,"aw"
.balign 16
.byte 2
.section .data.a,"aw"
.byte 1
.section .data.c,"aw"
.balign 4
.byte 3
'''
(p / 'start.s').write_text(assembly)
assert run(['clang', '-c', 'start.s', '-o', 'start.o'])['status'] == 0
expressions = {
    'plain': '.data.*',
    'name': 'SORT_BY_NAME(.data.*)',
    'alignment': 'SORT_BY_ALIGNMENT(.data.*)',
    'none': 'SORT_NONE(.data.*)',
    'reverse': 'REVERSE(.data.*)',
    'name-align': 'SORT_BY_NAME(SORT_BY_ALIGNMENT(.data.*))',
    'align-name': 'SORT_BY_ALIGNMENT(SORT_BY_NAME(.data.*))',
    'name-reverse': 'SORT_BY_NAME(REVERSE(.data.*))',
    'reverse-name': 'REVERSE(SORT_BY_NAME(.data.*))',
    'align-reverse': 'SORT_BY_ALIGNMENT(REVERSE(.data.*))',
    'reverse-align': 'REVERSE(SORT_BY_ALIGNMENT(.data.*))',
    'name-init': 'SORT_BY_NAME(SORT_BY_INIT_PRIORITY(.data.*))',
    'init-name': 'SORT_BY_INIT_PRIORITY(SORT_BY_NAME(.data.*))',
    'none-name': 'SORT_NONE(SORT_BY_NAME(.data.*))',
    'none-none': 'SORT_NONE(SORT_NONE(.data.*))',
    'name-name-reverse': 'SORT_BY_NAME(SORT_BY_NAME(REVERSE(.data.*)))',
    'name-align-reverse': 'SORT_BY_NAME(SORT_BY_ALIGNMENT(REVERSE(.data.*)))',
    'align-name-reverse': 'SORT_BY_ALIGNMENT(SORT_BY_NAME(REVERSE(.data.*)))',
    'align-align-reverse': 'SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(REVERSE(.data.*)))',
}
frontends = {}
for frontend, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
    d = p / ('bald-' + frontend)
    d.mkdir(exist_ok=True)
    link = d / name
    link.unlink(missing_ok=True)
    link.symlink_to(bald)
    frontends[frontend] = str(link)
rows, scripts = [], {}
for name, expr in expressions.items():
    script = ('ENTRY(_start)\nSECTIONS { . = 0x400000; .text : { *(.text) } '
              '.data 0x401000 : { head = .; *(' + expr + ') } }\n')
    filename = name + '.ld'
    scripts[filename] = script
    (p / filename).write_text(script)
    for route in ['direct', 'include']:
        path = filename
        if route == 'include':
            path = name + '-include.ld'
            scripts[path] = 'INCLUDE ' + filename + '\n'
            (p / path).write_text(scripts[path])
        for frontend, reference in [('gnu', ['/usr/bin/ld']), ('lld', [lld, '-flavor', 'gnu'])]:
            pair = []
            for tool, cmd in [('reference', reference), ('bald', [frontends[frontend]])]:
                out = p / f'{name}-{route}-{frontend}-{tool}.out'
                out.unlink(missing_ok=True)
                r = run(cmd + ['-T', path, 'start.o', '-o', out])
                r.update(case=name, expression=expr, route=route, frontend=frontend,
                         tool=tool, published=out.exists())
                if r['status'] == 0:
                    r['payload'] = payload(out)
                    r['exit'] = run([out])['status']
                    assert r['exit'] == bytes.fromhex(r['payload'])[0], r
                    r['sha256'] = hashlib.sha256(out.read_bytes()).hexdigest()
                    r['readelf'] = run(['readelf', '-h', '-lW', '-SW', '-sW', out])
                else:
                    assert not out.exists(), r
                pair.append(r)
            x, y = pair
            classification = ('acceptance' if (x['status'] == 0) != (y['status'] == 0)
                              else 'order' if x.get('payload') != y.get('payload') else 'match')
            for r in pair:
                r['classification'] = classification
            rows.extend(pair)
            print(name, route, frontend, classification, x['status'], y['status'], x.get('exit'), y.get('exit'))
metadata = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                assembly=assembly, scripts=scripts,
                tools={t: dict(path=v, sha256=hashlib.sha256(Path(v).read_bytes()).hexdigest(),
                               version=run([v, '--version']))
                       for t, v in [('bald', bald), ('gnu', '/usr/bin/ld'), ('lld', lld)]})
with gzip.open(p / 'matrix.json.gz', 'wt') as f:
    json.dump(dict(metadata=metadata, rows=rows), f, indent=2)
    f.write('\n')
