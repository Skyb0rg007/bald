#!/usr/bin/env python3
"""Regression coverage for F2089, F2168, F2170 and F2172."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
def run(*args):
    p = subprocess.run(list(map(str, args)), capture_output=True, env=dict(os.environ, BALD_CACHE='off'))
    assert p.returncode == 0, (args, p.stderr.decode())
    return p.stdout.decode()
def symbols(path):
    return {line.split()[-1]: int(line.split()[0], 16) for line in run('nm', path).splitlines() if len(line.split()) == 3}

with tempfile.TemporaryDirectory() as tmp:
    r = Path(tmp)
    for mode in ['ld', 'ld.lld']:
        (r/mode).symlink_to(binary)
    def source(name, text, triple='x86_64'):
        (r/(name+'.s')).write_text(text)
        run('llvm-mc', '-triple='+triple, '-filetype=obj', r/(name+'.s'), '-o', r/(name+'.o'))
        return r/(name+'.o')
    lib = source('lib', '.data\n.globl foo\n.type foo,@object\n.size foo,8\nfoo: .quad 5\n.text\n.globl func\nfunc: ret\n')
    run('ld', '-shared', lib, '-o', r/'lib.so')
    obj = source('input', '.globl _start\n.text\n_start: call func@PLT; mov foo@GOTPCREL(%rip),%rax; ret\n.data\n.quad 42\n.section .rodata\n.byte 7\n')
    for mode in ['ld', 'ld.lld']:
        for absent in ['.gnu.version_d', '.hash', '.iplt', '.igot.plt', '.rela.iplt']:
            (r/'s.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } .rodata : { *(.rodata) *('+absent+') } .got : { *(.data) gs = .; *(.got) ge = .; } }')
            run(r/mode, '-pie', '-T', r/'s.ld', obj, r/'lib.so', '-o', r/'out')
            syms = symbols(r/'out')
            assert syms['ge'] > syms['gs'], (mode, syms)
            line = next(line for line in run('readelf', '-SW', r/'out').splitlines() if '] .rodata ' in line)
            assert 'W' not in line, line
    for mode in ['ld', 'ld.lld']:
        for table in ['.got', '.got.plt', '.dynamic']:
            for host in [table, '.store']:
                (r/'s.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '+host+' : { *(.data) ts = .; *('+table+') te = .; } }')
                run(r/mode, '-pie', '-T', r/'s.ld', obj, r/'lib.so', '-o', r/'out')
                syms = symbols(r/'out')
                assert syms['te'] > syms['ts'], (mode, table, host, syms)
    obj = source('copy', '.globl _start\n.text\n_start: mov foo(%rip),%edi; mov foo@GOTPCREL(%rip),%rax; add (%rax),%edi; sub $10,%edi; mov $60,%eax; syscall\n.bss\n.space 8\n')
    (r/'s.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text) } .bss : { cs = .; *(.dynbss) ce = .; *(.bss) *(.got) *(.got.plt) } }')
    for mode in ['ld', 'ld.lld']:
        run(r/mode, '-dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-T', r/'s.ld', obj, r/'lib.so', '-o', r/'out')
        run('/lib64/ld-linux-x86-64.so.2', r/'out')
        relocs = run('readelf', '-rW', r/'out')
        addresses = [int(line.split()[0], 16) for line in relocs.splitlines() if 'R_X86_64_COPY' in line or 'R_X86_64_GLOB_DAT' in line]
        assert len(addresses) == 2 and len(set(addresses)) == 2, relocs
        if mode == 'ld':
            syms = symbols(r/'out')
            assert syms['ce'] - syms['cs'] == 8, syms
    obj = source('pe', '.text\n.globl entry\nentry: ret\n.section .ta,"dr"\n.long 0x1234\n', 'x86_64-windows-gnu')
    for middle in ['', '.other : { LONG(9) }']:
        (r/'s.ld').write_text('SECTIONS { . = 0x140001000; .xext : { *(.ta) } '+middle+' .xext : { ext_s = .; LONG(0x55) ext_e = .; } .text : { *(.text) } }')
        run(r/'ld', '-m', 'i386pep', '-e', 'entry', '-T', r/'s.ld', obj, '-o', r/'out.exe')
        syms = symbols(r/'out.exe')
        assert syms['ext_e'] - syms['ext_s'] == 4
        dump = run('objdump', '-s', '-j', '.xext', r/'out.exe')
        assert '34120000 55000000' in dump, dump
print('script payload regressions passed')
