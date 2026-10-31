#!/usr/bin/env python3
"""Regression checks for F2024/F2029/F2041/F2072/F2075/F2076/F2093."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
def run(args):
    p = subprocess.run(list(map(str, args)), capture_output=True, env=dict(os.environ, BALD_CACHE='off'))
    assert p.returncode == 0, (args, p.stderr.decode())
    return p.stdout.decode()
def section(path, name):
    data = path.read_bytes()
    bits, endian = data[4], '<' if data[5] == 1 else '>'
    if bits == 2:
        off = struct.unpack_from(endian+'Q', data, 40)[0]
        size, count, strings = struct.unpack_from(endian+'HHH', data, 58)
        fmt = endian+'IIQQQQIIQQ'
    else:
        off = struct.unpack_from(endian+'I', data, 32)[0]
        size, count, strings = struct.unpack_from(endian+'HHH', data, 46)
        fmt = endian+'IIIIIIIIII'
    headers = [struct.unpack_from(fmt, data, off+i*size) for i in range(count)]
    h = headers[strings]
    names = data[h[4]:h[4]+h[5]]
    h = next(h for h in headers if names[h[0]:].split(b'\0')[0].decode() == name)
    return data[h[4]:h[4]+h[5]], h, endian

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    lld, gnu = root/'ld.lld', root/'ld'
    lld.symlink_to(binary)
    gnu.symlink_to(binary)
    out = root/'out'
    def obj(triple, source):
        src = root/'input.s'
        src.write_text(source)
        path = root/'input.o'
        run(['llvm-mc', '-triple='+triple, '-filetype=obj', src, '-o', path])
        return path
    for triple, executable in [('aarch64', True), ('x86_64', False)]:
        o = obj(triple, '.text\n.long 0\n.section .note.GNU-stack,"",@progbits\n')
        run([gnu, '-r', '-z', 'execstack', o, '-o', out])
        assert bool(section(out, '.note.GNU-stack')[1][2] & 4) == executable
    o = obj('aarch64', '.globl sz\n.set sz,16\n.text\nadd x7,x7,:lo12:sz\nldr x0,[x0,:lo12:sz]\nret\n')
    run([gnu, '-shared', o, '-o', out])
    assert section(out, '.text')[0][:8] == bytes.fromhex('e7400091000840f9')
    for mode in ['-pie', '-shared']:
        o = obj('riscv64', '.text\n.globl _start\n_start: nop\n.data\n.word sz\n')
        run([gnu, mode, '--defsym=sz=0x1234', o, '-o', out])
        assert section(out, '.data')[0][:4] == bytes.fromhex('34120000')
    for triple in ['i386', 'aarch64', 'aarch64_be', 'riscv64', 'riscv32', 'powerpc64le', 'powerpc64']:
        o = obj(triple, '.section .text.dead,"ax"\ndead: .long 0\n.text\n.globl _start\n_start: .long 0\n.section .debug_info,"",@progbits\n.long 0x11111111\n.long dead+3-.\n.section .debug_ranges,"",@progbits\n.long dead+3-.\n')
        for linker in ([gnu, lld] if triple in ['i386', 'aarch64', 'aarch64_be'] else [lld]):
            run([linker, '--gc-sections', o, '-o', out])
            for name, tomb in [('.debug_info', 0), ('.debug_ranges', 1)]:
                data, _, endian = section(out, name)
                value = struct.unpack_from(endian+'I', data, len(data)-4)[0]
                # GNU clears all fields; LLD evaluates S=0 plus original A-P.
                expected = tomb if linker == gnu else (3-(4 if name == '.debug_info' else 0)) & 0xffffffff
                assert value == expected, (triple, linker, name, hex(value), hex(expected))
    o = obj('armv4t-none-eabi', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start: bl armlab\n bx lr\n.arm\n.globl armlab\narmlab: bx lr\n')
    run([lld, o, '-o', out])
    dis = run(['llvm-objdump', '-d', out])
    call = int(re.search(r'\bbl\s+0x([0-9a-f]+)', dis)[1], 16)
    thunk = int(re.search(r'^\s*([0-9a-f]+):.*\bbx\s+pc', dis, re.M)[1], 16)
    assert call == thunk, dis
    for triple, gap, ret in [('aarch64', '0x8000000', 'ret'), ('armv7-linux-gnueabi', '0x2000000', 'bx lr'), ('powerpc64le', '0x2000000', 'blr')]:
        o = obj(triple, f'.section .text.01,"ax"\n.globl _start\n_start: bl far\n{ret}\n.section .text.02,"ax"\n.globl far\nfar: bl _start\n{ret}\n.section .text.03,"ax"\nthird: bl _start\nbl far\n{ret}\n')
        script = root/'layout.ld'
        for first, second in [(f'ALIGN({gap})', f'ALIGN({gap})'), (f'. + {gap}', f'ALIGN({gap})')]:
            script.write_text(f'SECTIONS {{ .text 0x10000 : {{ *(.text.01) . = {first}; *(.text.02) . = {second}; *(.text.03) }} }}')
            for linker in [gnu, lld]:
                run([linker, '-T', script, o, '-o', out])
                data, header, _ = section(out, '.text')
                end = header[3]+header[5]
                dis = run(['llvm-objdump', '-d', '--start-address='+hex(end-128), out])
                for target in re.findall(r'\bbl\s+0x([0-9a-f]+)', dis):
                    address = int(target, 16)
                    assert header[3] <= address < end, dis
                    offset = address-header[3]
                    assert any(data[offset:offset+4]), dis
                out.unlink()
print('Seven backlog repair regressions passed')
