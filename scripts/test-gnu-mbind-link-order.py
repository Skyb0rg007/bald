#!/usr/bin/env python3
"""GNU MBIND preserves LINK_ORDER targets under -r and GNU unique semantics."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile

BINARY = Path(sys.argv[1]).resolve()


def sections(path):
    data = path.read_bytes()
    start = struct.unpack_from('<Q', data, 40)[0]
    width, count, strings = struct.unpack_from('<HHH', data, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, start + i * width) for i in range(count)]
    table = rows[strings]
    names = data[table[4]:table[4] + table[5]]
    result = [(names[row[0]:].split(b'\0')[0].decode(), row) for row in rows]
    return [(name, row[5], row[7], result[row[6]][0] if row[6] else '',
             data[row[4]:row[4] + row[5]])
            for name, row in result if row[2] & 0x01000000]


with tempfile.TemporaryDirectory(prefix='bald-mbind-link-order-') as temporary:
    root = Path(temporary)
    source = root / 'order.s'
    source.write_text('''
.text
.globl _start
_start: ret
.section .text.a,"ax",@progbits
fa: ret
.section .text.b,"ax",@progbits
fb: ret
.section .mbind.o,"ado",@progbits,.text.a,3
.byte 1
.section .mbind.o,"ado",@progbits,.text.b,3
.byte 2
''')
    subprocess.run(['as', source, '-o', root / 'order.o'], check=True)
    cells = 0
    for partial in [[], ['-r']]:
        for unique in [[], ['--unique'], ['--unique=.mbind*'], ['--unique=.mbind.o']]:
            facts = []
            for linker in ['ld', str(BINARY)]:
                output = root / ('gnu' if linker == 'ld' else 'bald')
                command = [linker] if linker == 'ld' else [linker, '--no-fork', '--threads=1']
                result = subprocess.run([*command, *partial, *unique, root / 'order.o', '-o', output],
                                        capture_output=True, env=dict(os.environ, BALD_CACHE='0'))
                assert result.returncode == 0, (command, result.stderr)
                assert b'point into several output sections' not in result.stderr, result.stderr
                facts.append(sections(output))
            assert facts[0] == facts[1], (partial, unique, facts)
            assert len(facts[0]) == (2 if partial else 1), facts
            cells += 1
    print(f'{cells} GNU MBIND LINK_ORDER/unique cells passed (16 actual links)')
