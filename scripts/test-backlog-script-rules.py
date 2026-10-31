#!/usr/bin/env python3
"""Regression coverage for script lexical, sequential and CLASS rules."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

os.environ["BALD_CACHE"] = "off"
binary = Path(sys.argv[1]).resolve()
def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs)
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for name in ('ld', 'ld.lld'):
        Path(name).symlink_to(binary)
    Path('s.s').write_text('.globl _start\n.text\n_start: ret\n.section .a,"a"\n.long 21\n')
    run('as', 's.s', '-o', 's.o')
    def link(script, lld=False):
        Path('s.ld').write_text(script)
        run('./ld.lld' if lld else './ld', 's.o', '-T', 's.ld', '-o', 'out', env={**os.environ, 'BALD_CACHE':'off'})
    def data():
        run('objcopy', '--dump-section', '.o=bytes', 'out')
        return Path('bytes').read_bytes()
    for lld in (False, True):
        link('SECTIONS { . = 0x400000; .text : { *(.text) } .o : { QUAD(DEFINED(x) ? 1 : 2) } x = 7; }', lld)
        assert int.from_bytes(data(), 'little') == 2
    link('x = 3; SECTIONS { . = 0x400000; .text : { *(.text) } .o : { QUAD(x) } } x = 7;')
    assert int.from_bytes(data(), 'little') == 3
    link('x = 3; SECTIONS { . = 0x400000; .text : { *(.text) } .o : { QUAD(x) } } x = 7;', True)
    assert int.from_bytes(data(), 'little') == 7
    for expr in ('DATA_SEGMENT_ALIGN(4096,4096) + 1', 'DATA_SEGMENT_END(.) + 1', 'MAX(DATA_SEGMENT_END(.),9)', 'DATA_SEGMENT_END(.) ? 3 : 4'):
        link(f'SECTIONS {{ . = 0x400000; .text : {{ *(.text) }} .o : {{ v = {expr}; QUAD(v) }} }}')
        assert int.from_bytes(data(), 'little') == 0
    for body, expected in (('CLASS(c) BYTE(85)', b'\x15\0\0\0\x55'), ('BYTE(85) CLASS(c)', b'\x55\x15\0\0\0'), ('CLASS(c) . += 8;', b'\x15\0\0\0'+bytes(8))):
        link(f'SECTIONS {{ CLASS(c) {{ *(.a) }} . = 0x400000; .text : {{ *(.text) }} .o : {{ {body} }} }}', True)
        assert data() == expected, (body, data())
        assert run('readelf','-SW','out').stdout.count(b' .o ') == 1
    Path('-lq').write_bytes(Path('s.o').read_bytes())
    Path('s.ld').write_text('INPUT("-lq")')
    run('./ld', '-T', 's.ld', '-o', 'out')
    native = b'libq\xff.a'
    run(b'ar', b'rcs', native, b's.o')
    Path('s.ld').write_bytes(b'SEARCH_DIR("."); INPUT("-lq\xff")')
    run('./ld.lld', '-T', 's.ld', '-o', 'out')
print('script backlog regressions passed')
