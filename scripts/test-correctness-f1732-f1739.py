#!/usr/bin/env python3
"""Focused ELF output regressions for correctness backlog F1732--F1739."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()

def run(*args):
    result = subprocess.run(args, capture_output=True, text=True)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout


def sections(path):
    data = Path(path).read_bytes()
    assert data[4:6] == b'\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    count, names = struct.unpack_from('<HH', data, 60)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + 64*i) for i in range(count)]
    table = headers[names]
    strings = data[table[4]:table[4]+table[5]]
    return {strings[h[0]:].split(b'\0')[0].decode(): h for h in headers}


with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    for mode in ('ld', 'ld.lld'):
        Path(mode).symlink_to(binary)
    def obj(name, source, target=None):
        Path(name+'.s').write_text(source)
        if target:
            run('clang', '-target', target, '-c', name+'.s', '-o', name+'.o')
        else:
            run('as', name+'.s', '-o', name+'.o')
    def link(name, script, mode='ld', *flags):
        Path(name+'.ld').write_text(script)
        run('./'+mode,
            *flags, '-T', name+'.ld', name+'.o', '-o', name+'.out')
        return sections(name+'.out')

    obj('tls', '.globl _start\n.text\n_start: ret\n.section .tbss,"awT",@nobits\n.balign 8\n.zero 8\n.data\n.quad 2\n.bss\n.zero 8\n')
    for mode in ('ld', 'ld.lld'):
        link('tls', 'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x10000); .tdata : { *(.tdata) } .tbss : { *(.tbss) } .data : { *(.data) } .bss : { *(.bss) } }', mode)
        assert 'RWE' not in run('readelf', '-lW', 'tls.out')
    print('F1735 PASS')

    for tls in (True, False):
        name = 'lma'
        prefix = 't' if tls else ''
        obj(name, '.globl _start\n.text\n_start: ret\n.section .'+prefix+'data,"aw'+('T' if tls else '')+'"\n.byte 1\n.section .'+prefix+'bss,"aw'+('T' if tls else '')+'",@nobits\n.balign 32\n.zero 12\n.section .rom2,"a"\n.byte 7\n')
        s = link(name, 'MEMORY { FLASH (rx) : ORIGIN = 0x10000000, LENGTH = 1M RAM (wx) : ORIGIN = 0x20000000, LENGTH = 1M } SECTIONS { .text : { *(.text) } > FLASH .'+prefix+'data : ALIGN_WITH_INPUT { *(.'+prefix+'data) } > RAM AT> FLASH .'+prefix+'bss : ALIGN_WITH_INPUT { *(.'+prefix+'bss) } > RAM AT> FLASH .rom2 : { *(.rom2) } > FLASH }')
        assert s['.rom2'][3] == (0x10000021 if tls else 0x1000002d), s
    print('F1734 PASS')

    obj('hidden', '.globl f\nf: ret\n')
    link('hidden', 'SECTIONS { .text : { *(.text) } } PROVIDE_HIDDEN(q2 = 0x10); q1 = q2; q2 = 5;', 'ld.lld', '-shared')
    assert 'q2' not in run('readelf', '--dyn-syms', '-W', 'hidden.out')
    assert 'HIDDEN' in run('readelf', '-sW', 'hidden.out')
    print('F1739 PASS')

    Path('defaults.ld').write_text('PROVIDE(p = 9);')
    Path('board.ld').write_text('SECTIONS { .text 0x10000 : { *(.text) } x = 2; }')
    run('./ld', 'hidden.o', 'defaults.ld', '-T', 'board.ld', '-o', 'provided.out')
    print('F1738 PASS')

    obj('orphan', '.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n')
    for anchor in ('.rodata', '.sdata'):
        s = link('orphan', 'SECTIONS { . = 0x400000; .text : { *(.text*) } '+anchor+' : { *(.nothing) } .data : { *(.data*) } }')
        assert s['.bss'][3] < s['.data'][3], s
    obj('hold', '.globl _start\n_start: ret\n.section .data.4,"aw"\n.quad 1\n.section .tdata,"awT"\n.quad 2\n')
    s = link('hold', 'SECTIONS { . = 0x400000; .text : { *(.text*) } . = ALIGN(0x1000); .rodata : { *(.rodata.*) . = ALIGN(64); } .tdata : { *(.tdata) } }')
    assert s['.data.4'][3] < 0x401000, s
    assert s['.tdata'][3] == 0x401000, s
    print('F1736 PASS')

    obj('rank', '.globl _start\n_start: mov x@GOTPCREL(%rip), %rax\nret\n.data\n.globl x\nx: .quad 1\n.bss\n.zero 8\n')
    s = link('rank', 'SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .got : { *(.got) } .bss : { *(.bss) } }', 'ld.lld', '-pie', '--no-dynamic-linker', '--no-relax')
    assert s['.dynamic'][3] >= s['.got'][3]+s['.got'][5], s
    print('F1733 PASS')

    obj('combined', '.text\n.globl f\nf: call ext@PLT\nmov gv@GOTPCREL(%rip), %rax\nret\n.data\n.globl gv\ngv: .quad f\n')
    s = link('combined', 'SECTIONS { .text 0x1000 : { *(.text*) } .data : { *(.data*) } } reloc_size = SIZEOF(.rela.dyn);', 'ld', '-shared', '--hash-style=both')
    assert '.rela.plt' not in s, s
    assert s['.rela.dyn'][5] == 72, s
    assert s['.rela.dyn'][3] > s['.gnu.hash'][3], s
    assert s['.dynamic'][3]+s['.dynamic'][5] <= s['.got'][3], s
    raw = Path('combined.out').read_bytes()
    tail = struct.unpack_from('<QQq', raw, s['.rela.dyn'][4]+48)
    assert tail[1] & 0xffffffff == 7, tail
    assert any('0000000000000048' in line and line.endswith('reloc_size') for line in run('readelf', '-sW', 'combined.out').splitlines())
    for mode, flags in [('ld', ('-z', 'nocombreloc')), ('ld.lld', ())]:
        separate = link('combined', 'SECTIONS { .text 0x1000 : { *(.text*) } .data : { *(.data*) } }', mode, '-shared', *flags)
        assert '.rela.plt' in separate, separate
    print('F1737 PASS')

    for name, target, source in [('a64', 'aarch64-linux-gnu', '.globl f\nf: adr x0, x\nret\n.data\nx: .quad 1\n'), ('rv', 'riscv64-linux-gnu', '.globl f\nf: lla a0, x\nret\n.data\nx: .quad 1\n')]:
        obj(name, source, target)
        for kind in ('-shared', '-pie'):
            run('./ld', kind, name+'.o', '-o', name+'.out')
            s = sections(name+'.out')
            assert s['.got'][5] == 8, s
            raw = Path(name+'.out').read_bytes()
            assert struct.unpack_from('<Q', raw, s['.got'][4])[0] == s['.dynamic'][3], s
            assert s['.got.plt'][5] == (24 if name == 'a64' else 16), s
        run('./ld.lld', '-shared', name+'.o', '-o', name+'.out')
        s = sections(name+'.out')
        assert '.got' not in s and '.got.plt' not in s, s
    print('F1732 PASS')
