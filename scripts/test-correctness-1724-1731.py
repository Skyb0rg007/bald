#!/usr/bin/env python3
"""End-to-end regressions for built-in/script placement and root retention."""
import os
import re
import struct
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()

def run(*args, cache='0', patch=False):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True,
                       env={**os.environ, 'BALD_CACHE': cache, 'RAYON_NUM_THREADS': '1'})
    assert p.returncode == 0, (args, p.stderr)
    if patch:
        assert 'replace-link' in p.stderr, p.stderr
    return p.stdout

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    ld = d / 'ld'
    lld = d / 'ld.lld'
    generic = d / 'bald'
    generic.symlink_to(binary)
    ld.symlink_to(binary)
    lld.symlink_to(binary)
    def obj(name, source):
        s = d / (name + '.s')
        s.write_text(source)
        o = d / (name + '.o')
        run('as', s, '-o', o)
        return o
    o = obj('base', '.globl _start\n_start: ret\n.data\nd: .quad 1\n.bss\n.zero 16\n')
    out = d / 'out'
    run(ld, o, '-Trodata-segment=0x600000', '-o', out)
    assert '0000000000600000 d d' in run('nm', out)
    run(ld, o, '-Trodata-segment=0x600123', '-o', out)
    assert '0000000000601123 d d' in run('nm', out)
    data_only = obj('data_only', '.data\nd: .quad 1\n')
    run(ld, data_only, '-Trodata-segment=0x600000', '-o', out)
    assert '0000000000600000 d d' in run('nm', out)
    for flag in ['-Tbss=0x700000', '--section-start=.bss=0x700000']:
        run(ld, o, flag, '-o', out)
        syms = {line.split()[-1]: line.split()[0] for line in run('nm', out).splitlines()}
        assert syms['__bss_start'] == syms['_edata'], syms
    bss_only = obj('bss_only', '.globl _start\n_start: ret\n.bss\n.zero 16\n')
    run(ld, bss_only, '-Tbss=0x700000', '-o', out)
    syms = {line.split()[-1]: line.split()[0] for line in run('nm', out).splitlines()}
    assert syms['__bss_start'] == syms['_edata'] == '0000000000402000', syms
    for flags in [[], ['-shared']]:
        run(lld, o, '-u', 'unused_root', *flags, '-o', out)
        assert 'unused_root' not in run('readelf', '-sW', out)
    library = d / 'libroot.so'
    run(lld, o, '-shared', '-u', 'unused_root', '-o', library)
    run(lld, o, library, '--no-allow-shlib-undefined', '-o', out)
    referenced = obj('referenced', '.data\n.quad live_root\n')
    run(lld, referenced, '-shared', '-u', 'live_root', '-o', out)
    assert 'live_root' in run('readelf', '-sW', out)
    seed = obj('seed', '.text\n.globl forced_symbol\nforced_symbol: ret\n')
    archive = d / 'libseed.a'
    run('ar', 'rcs', archive, seed)
    run(lld, o, '-u', 'forced_symbol', archive, '-o', out)
    assert ' T forced_symbol' in run('nm', out)
    for flags in [['-G8'], ['-Y/usr/lib']]:
        run(ld, o, *flags, '-o', out)
    script = d / 's.ld'
    script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } . = ALIGN(0x1000); . = ALIGN(0x1000); s = .; .x : { *(.x) } }')
    x = obj('x', '.section .x,"ax"\nnop\n')
    for flag in ['-dT=', '--dT=']:
        run(ld, o, x, flag + str(script), '-o', out)
        assert ' T s' in run('nm', out)
    run(ld, o, x, '--dT', script, '-o', out)
    orphan = obj('orphan', '.globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n.section .noinit,"aw",@nobits\n.zero 16\n')
    script.write_text('MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 128K } SECTIONS { .text : { *(.text) } >RAM .bss : { *(.bss) } >RAM .stk : { . = . + 0x100; } >RAM }')
    run(lld, orphan, '-T', script, '-o', out)
    headers = run('objdump', '-h', out)
    assert '20000009' in next(line for line in headers.splitlines() if '.noinit' in line), headers
    # Empty aligned trailing contributions own symbols outside sh_size.
    main = d / 'm.c'
    main.write_text('int f(int); int main(void){return f(3);}')
    a = d / 'a.c'
    run('gcc', '-O1', '-c', main, '-o', d / 'm.o')
    def compile_a(body):
        a.write_text('int D=4; int Z[100]; int f(int x){' + body + '}')
        run('gcc', '-O1', '-c', a, '-o', d / 'a.o')
    compile_a('return x+D+Z[x];')
    run('gcc', '-B' + str(d), '-Wl,--incremental', d / 'm.o', d / 'a.o', '-o', out, cache=str(d / 'cache'))
    compile_a('volatile int r=x; for(int i=0;i<x;i++)r+=i*7; return r+D+Z[x];')
    run('gcc', '-B' + str(d), '-Wl,--incremental,--stats', d / 'm.o', d / 'a.o', '-o', out, cache=str(d / 'cache'), patch=True)
    tmc = [line for line in run('readelf', '-sW', out).splitlines() if '__TMC_' in line]
    assert tmc and all(' ABS ' not in line for line in tmc), tmc
    # Explicit section-symbol DIR32 + nonzero addend, as GNU as emits it.
    def coff(name, source):
        source_path = d / (name + '.s')
        source_path.write_text(source)
        result = d / (name + '.obj')
        run('clang', '--target=i686-pc-windows-msvc', '-c', source_path, '-o', result)
        return result
    entry = coff('entry', '.text\n.globl _entry\n_entry: call _core; ret\n.section .rdata,"dr"\n.space 4096\n')
    def changed(padding):
        return coff('changed', f'.text\n.space 4,0x90\n.globl _core\n_core: mov $7,%eax; ret\n.space {padding},0x90\n.globl _addr\n_addr: mov $.text+4,%eax; ret\n')
    pe = d / 'app.exe'
    flags = ['--no-fork', '--stats', '/incremental', '/nodefaultlib', '/safeseh:no',
             '/entry:entry', '/subsystem:console', '/export:addr', '/out:' + str(pe)]
    obj1 = changed(0)
    run(generic, *flags, entry, obj1, cache=str(d / 'pe-cache'))
    changed(4096)
    p = subprocess.run(list(map(str, [generic, *flags, entry, obj1])), capture_output=True, text=True,
                       env={**os.environ, 'BALD_CACHE': str(d / 'pe-cache'), 'RAYON_NUM_THREADS': '1'})
    assert p.returncode == 0 and 'pe-replace:' in p.stderr, p.stderr
    data = pe.read_bytes()
    nt = struct.unpack_from('<I', data, 0x3c)[0]
    count, optional = struct.unpack_from('<H', data, nt + 6)[0], struct.unpack_from('<H', data, nt + 20)[0]
    table = nt + 24 + optional
    def at(rva, size):
        for i in range(count):
            virtual_size, address, raw_size, offset = struct.unpack_from('<IIII', data, table + i * 40 + 8)
            if address <= rva < address + max(virtual_size, raw_size):
                return data[offset + rva - address:offset + rva - address + size]
        raise AssertionError(rva)
    exports = run('llvm-readobj', '--coff-exports', pe)
    addr = int(re.search(r'Name: addr\s+RVA: (0x[0-9A-Fa-f]+)', exports).group(1), 16)
    code = at(addr, 5)
    if code[0] == 0xe9:
        addr += 5 + struct.unpack_from('<i', code, 1)[0]
    code = at(addr, 6)
    assert code[0] == 0xb8, code
    pointer = struct.unpack_from('<I', code, 1)[0] - struct.unpack_from('<I', data, nt + 52)[0]
    entry_rva = struct.unpack_from('<I', data, nt + 40)[0]
    call = at(entry_rva, 5)
    assert call[0] == 0xe8, call
    called = entry_rva + 5 + struct.unpack_from('<i', call, 1)[0]
    assert pointer == called, (hex(pointer), hex(called))
print('F1724–F1731 passed')
