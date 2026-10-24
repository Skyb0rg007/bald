#!/usr/bin/env python3
"""F183: differential region selection, including rejection and explicit overrides."""
import itertools
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
env = dict(os.environ, BALD_CACHE='0')
def run(args):
    return subprocess.run(list(map(str, args)), env=env, capture_output=True, timeout=30)
def address(path):
    data = path.read_bytes()
    table = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names = struct.unpack_from('<HHH', data, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, table+i*stride) for i in range(count)]
    strings = rows[names]
    strings = data[strings[4]:strings[4]+strings[5]]
    return next((r[3] for r in rows if strings[r[0]:].split(b'\0',1)[0] == b'.payload' and r[5]), None)
with tempfile.TemporaryDirectory(prefix='bald-memory-predicates-') as temporary:
    root = Path(temporary)
    cases = 0
    attributes = ['r','w','x','a','i','!x','!r','rx','rw','r!w','a!x','a!r!x','a!xr','W','A!X','rwxai','a!i']
    for flags, kind, attr, override, length, size in itertools.product(
            ['a','aw','ax','awx','aT','awT',''], ['progbits','nobits','note'], attributes,
            [False, True], [0, 16], [0, 8]):
        # TLS NOTE is not a supported assembler section combination.
        if 'T' in flags and kind == 'note':
            continue
        source = root/'x.s'
        source.write_text(f'.section .payload,"{flags}",@{kind}\n.space {size}\n')
        obj = root/'x.o'
        assembled = run(['as',source,'-o',obj])
        assert assembled.returncode == 0, assembled.stderr
        script = root/'s.ld'
        script.write_text(f'MEMORY {{ first ({attr}) : ORIGIN = 0x10000, LENGTH = {length} second (a) : ORIGIN = 0x20000, LENGTH = 16 }} SECTIONS {{ .payload : {{ *(.payload) }}'+(' > second' if override else '')+' /DISCARD/ : { *(*) } }')
        results = []
        for linker in ['ld', binary]:
            out = root/('ref' if linker == 'ld' else 'candidate')
            result = run([linker,'-T',script,obj,'-o',out])
            results.append((result.returncode == 0, address(out) if result.returncode == 0 else None))
        assert results[0] == results[1], (flags,kind,attr,override,length,results)
        cases += 1
    print(f'{cases} GNU/candidate region and overflow comparisons passed')
