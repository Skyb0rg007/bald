#!/usr/bin/env python3
"""Cross-target IFUNC and canonical import regressions (requires clang/readelf/gcc).

Usage: scripts/test-ifunc-backlog.py target/debug/bald
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()

def run(*args):
    p = subprocess.run(list(map(str, args)), text=True, capture_output=True)
    assert p.returncode == 0, f'{args} exit={p.returncode}:\n{p.stdout}\n{p.stderr}'
    return p.stdout

def symbols(path, dynamic=False):
    result = {}
    for line in run('readelf', '--dyn-syms' if dynamic else '-s', '-W', path).splitlines():
        w = line.replace('<OS specific>: 10', 'IFUNC').split()
        if len(w) >= 8 and w[0].endswith(':') and w[0][:-1].isdigit():
            result[w[7]] = (int(w[1], 16), w[3])
    return result

def word(path, symbol, width):
    address = symbols(path)[symbol][0]
    data = path.read_bytes()
    endian = 'little' if data[5] == 1 else 'big'
    for line in run('readelf', '-SW', path).splitlines():
        w = line.split()
        if 'PROGBITS' in w:
            i = w.index('PROGBITS')
            base, offset, size = map(lambda s: int(s, 16), w[i+1:i+4])
            if base <= address < base + size:
                at = offset + address - base
                return int.from_bytes(data[at:at+width], endian)
    raise AssertionError(symbol)

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    os.chdir(root)
    for name in ('ld', 'ld.lld'):
        (root / name).symlink_to(binary)
    def obj(name, source, target):
        Path(name + '.s').write_text(source)
        run('clang', '--target=' + target, '-c', name + '.s', '-o', name + '.o')
        return name + '.o'
    def link(lld, output, *args):
        run(root / ('ld.lld' if lld else 'ld'), *args, '-o', output)
        return root / output

    # F2011: allocated words keep the canonical copy, including an addend.
    for target, direct, width in [
        ('aarch64-linux-gnu', 'adrp x0, arr\nadd x0,x0,:lo12:arr', 8),
        ('aarch64_be-linux-gnu', 'adrp x0, arr\nadd x0,x0,:lo12:arr', 8),
        ('s390x-linux-gnu', 'larl %r2,arr', 8),
        ('powerpc-linux-gnu', 'lis 3,arr@ha\naddi 3,3,arr@l', 4),
    ]:
        lib = obj('lib', '.data\n.globl arr\n.type arr,@object\n.size arr,32\narr: .space 32\n', target)
        link(True, 'lib.so', '-shared', lib)
        main = obj('main', f'.text\n.globl _start\n_start:\n{direct}\n.data\n.globl ptr\nptr: .{ "quad" if width == 8 else "long"} arr+16\n', target)
        exe = link(True, 'copy', main, 'lib.so')
        assert word(exe, 'ptr', width) == symbols(exe)['arr'][0] + 16, target
        print('F2011', target)

    lib = obj('function', '.text\n.globl libf\n.type libf,@function\nlibf: ret\n', 'aarch64-linux-gnu')
    link(True, 'lib.so', '-shared', lib)
    main = obj('function_ref', '.text\n.globl _start\n_start: adrp x0,libf\nadd x0,x0,:lo12:libf\n.weak wu\nadrp x1,:got:wu\nldr x1,[x1,:got_lo12:wu]\n.data\n.globl ptr\nptr: .quad libf+8\n.section .rodata\n.globl const_ptr\nconst_ptr: .quad libf\n', 'aarch64-linux-gnu')
    image = link(True, 'function', main, 'lib.so')
    assert word(image, 'ptr', 8) == symbols(image)['libf'][0] + 8
    assert word(image, 'const_ptr', 8) == symbols(image)['libf'][0]
    print('F2011 canonical function with loader-bound GOT')

    for target, body, call in [
        ('aarch64-linux-gnu', 'ret', 'bl fn'),
        ('riscv64-linux-gnu', 'ret', 'call fn'),
    ]:
        source = f'.text\n.globl fn\n.protected fn\n.type fn,@gnu_indirect_function\nfn: {body}\n.globl caller\ncaller: {call}\nret\n'
        lib = obj('ifunc', source, target)
        image = link(False, 'protected.so', '-shared', lib)
        assert 'IRELATIVE' in run('readelf', '-rW', image), target
        print('F2042', target)

    lib = obj('word', '.text\n.globl fn\n.hidden fn\n.type fn,@gnu_indirect_function\nfn: ret\n.data\n.globl ptr\nptr: .quad fn\n', 'aarch64-linux-gnu')
    for flags in [('-shared',), ('-pie',)]:
        image = link(False, 'word.so', *flags, lib)
        address = symbols(image)['ptr'][0]
        assert any(int(w[0],16) == address and 'IRELATIVE' in line
                   for line in run('readelf', '-rW', image).splitlines()
                   if (w := line.split()) and all(c in '0123456789abcdefABCDEF' for c in w[0])), flags
    print('F2073 AArch64')

    source = '.text\n.globl fn\n.type fn,@gnu_indirect_function\nfn: ret\n.globl get_fn\nget_fn: adrp x0,:got:fn\nldr x0,[x0,:got_lo12:fn]\nret\n.globl get_alias\nget_alias: adrp x0,:got:alias\nldr x0,[x0,:got_lo12:alias]\nret\n'
    lib = obj('got_alias', source, 'aarch64-linux-gnu')
    for assignment in ['alias = fn;', 'PROVIDE(alias = fn);']:
        Path('alias.ld').write_text(assignment)
        image = link(False, 'got_alias', lib, 'alias.ld')
        offsets = {int(w[0],16) for line in run('readelf','-rW',image).splitlines()
                   if 'IRELATIVE' in line and (w := line.split())}
        for name in ['get_fn', 'get_alias']:
            code = word(image, name, 8)
            adrp, ldr = code & 0xffffffff, code >> 32
            imm = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)
            if imm & (1 << 20): imm -= 1 << 21
            slot = (symbols(image)[name][0] & ~4095) + (imm << 12) + ((ldr >> 10) & 4095)*8
            assert slot in offsets, (name, slot, offsets)
    print('F2066 AArch64')

    # A library's aliases of a canonical protected IFUNC share its FUNC stub.
    for target, direct in [('x86_64-linux-gnu', 'lea fn(%rip),%rax\nret'),
                           ('aarch64-linux-gnu', 'adrp x0,fn\nadd x0,x0,:lo12:fn\nret')]:
        alias_load = 'mov alias@GOTPCREL(%rip),%rax\nret' if target.startswith('x86') else 'adrp x0,:got:alias\nldr x0,[x0,:got_lo12:alias]\nret'
        lib = obj('alias', f'.text\n.globl fn\n.protected fn\n.type fn,@gnu_indirect_function\nfn: ret\n.globl get\nget: {direct}\n.globl get_alias\nget_alias: {alias_load}\n', target)
        for assignment in ['alias = fn;', 'PROVIDE(alias = fn);']:
            Path('alias.ld').write_text(assignment)
            # Force PROVIDE to materialize even without an input reference.
            image = link(True, 'alias.so', '-shared', '-u', 'alias', lib, '-T', 'alias.ld')
            syms = symbols(image, True)
            assert syms['alias'] == syms['fn'] and syms['fn'][1] == 'FUNC', syms
        image = link(True, 'alias.so', '-shared', lib, '--defsym=alias=fn')
        syms = symbols(image, True)
        assert syms['alias'] == syms['fn'] and syms['fn'][1] == 'FUNC', syms
        print('F2138', target)

    # PIC GOT loads in a fixed GNU executable obtain resolver results for aliases.
    Path('main.c').write_text('static int impl(void){return 6;}\nstatic void *res(void){return impl;}\nint fn(void) __attribute__((ifunc("res")));\nextern int alias(void);\nint main(void){return fn()!=6 || alias()!=6 || fn!=alias;}\n')
    run('gcc', '-fPIC', '-O1', '-c', 'main.c', '-o', 'main.o')
    for assignment in ['alias = fn;', 'PROVIDE(alias = fn);']:
        Path('alias.ld').write_text(assignment)
        run('gcc', '-B' + str(root) + '/', '-no-pie', '-Wl,-E', 'main.o', 'alias.ld', '-o', 'main')
        run(root / 'main')
    print('F2066 x86-64')

    Path('canonical.c').write_text('static int impl(void){return 6;}\nstatic void *res(void){return impl;}\nint fn(void) __attribute__((ifunc("res"),visibility("protected")));\nvoid *direct(void){return fn;}\n')
    Path('compare.c').write_text('extern int fn(void),alias(void); extern void *direct(void); int check(void){return fn()!=6 || alias()!=6 || direct()!=(void*)alias;}\n')
    Path('runner.c').write_text('extern int check(void); int main(void){return check();}\n')
    run('gcc', '-fPIC', '-O1', '-c', 'canonical.c', 'compare.c')
    for assignment in ['alias = fn;', 'PROVIDE(alias = fn);']:
        Path('alias.ld').write_text(assignment)
        run('gcc', '-B' + str(root) + '/', '-fuse-ld=lld', '-shared', 'canonical.o', 'compare.o', 'alias.ld', '-o', 'canonical.so')
        run('gcc', 'runner.c', './canonical.so', '-Wl,-rpath,' + str(root), '-o', 'runner')
        run(root / 'runner')
    print('F2138 native pointer equality')

    # F2210: every PIC data word uses the resolver, including RELRO and locals.
    for target, width in [('riscv64-linux-gnu', 8), ('riscv32-linux-gnu', 4)]:
        directive = '.quad' if width == 8 else '.word'
        for visibility in ['.globl fn', '.globl fn\n.hidden fn', '.local fn']:
            lib = obj('rv_words', f'.text\n{visibility}\n.type fn,@gnu_indirect_function\nfn: ret\n.data\n.globl ptr\nptr: {directive} fn\n.section .data.rel.ro,"aw"\n.globl cptr\ncptr: {directive} fn\n', target)
            for flags in [('-pie',), ('-pie', '-z', 'now'), ('-shared', '-Bsymbolic')]:
                image = link(False, 'rv_words', *flags, lib)
                relocs = run('readelf', '-rW', image)
                offsets = {int(w[0], 16) for line in relocs.splitlines()
                           if 'IRELATIVE' in line and (w := line.split())}
                for name in ['ptr', 'cptr']:
                    assert symbols(image)[name][0] in offsets, relocs
    print('F2210 RISC-V data and RELRO')

    # F2211: decode both AUIPC/LD pairs; each must name a resolver slot.
    source = '.text\n.option norelax\n.globl fn\n.type fn,@gnu_indirect_function\nfn: ret\n.globl get_fn\nget_fn: auipc a0,%got_pcrel_hi(fn)\nld a0,%pcrel_lo(get_fn)(a0)\nret\n.globl get_alias\nget_alias: auipc a0,%got_pcrel_hi(alias)\nld a0,%pcrel_lo(get_alias)(a0)\nret\n'
    lib = obj('rv_alias', source, 'riscv64-linux-gnu')
    for assignment in ['alias = fn;', 'PROVIDE(alias = fn);']:
        Path('alias.ld').write_text(assignment)
        for flags in [(), ('-static',)]:
            image = link(False, 'rv_alias', *flags, lib, 'alias.ld')
            offsets = {int(w[0], 16) for line in run('readelf', '-rW', image).splitlines()
                       if 'IRELATIVE' in line and (w := line.split())}
            for name in ['get_fn', 'get_alias']:
                code = word(image, name, 8)
                hi, lo = code & 0xfffff000, (code >> 52) & 4095
                if hi & (1 << 31): hi -= 1 << 32
                if lo & 2048: lo -= 4096
                slot = symbols(image)[name][0] + hi + lo
                assert slot in offsets, (name, slot, offsets)
    print('F2211 RISC-V fixed GOT aliases')

    # F2224 and F2231: binding and exported type must match GOT semantics.
    for target, load, relocation in [
        ('aarch64-linux-gnu', 'adrp x0,:got:fn\nldr x0,[x0,:got_lo12:fn]', 'R_AARCH64_GLOB_DAT'),
        ('riscv64-linux-gnu', 'auipc a0,%got_pcrel_hi(fn)\nld a0,%pcrel_lo(get)(a0)', 'R_RISCV_64'),
    ]:
        for protected in ['', '.protected fn']:
            lib = obj('got_metadata', f'.text\n.globl fn,get\n{protected}\n.type fn,@gnu_indirect_function\nfn: ret\nget: {load}\nret\n', target)
            image = link(False, 'got_metadata.so', '-shared', lib)
            relocs = run('readelf', '-rW', image)
            assert any(relocation in line and 'fn' in line for line in relocs.splitlines()), relocs
            dependency = obj('dependency', '.text\n.globl external\nexternal: ret\n', target)
            link(False, 'dependency.so', '-shared', dependency)
            image = link(False, 'got_metadata', '--export-dynamic', '--dynamic-linker=/lib/ld.so', '--no-as-needed', lib, 'dependency.so')
            assert symbols(image, True).get('fn', (0, 'MISSING'))[1] == 'IFUNC', run('readelf', '-sW', image)
            assert 'IRELATIVE' in run('readelf', '-rW', image)
    print('F2224 protected symbolic GOT; F2231 exported resolver metadata')

    # A direct fixed-address AArch64 reference instead establishes a canonical FUNC.
    lib = obj('canonical_fixed', '.text\n.globl fn,get\n.type fn,@gnu_indirect_function\nfn: ret\nget: adrp x0,:got:fn\nldr x0,[x0,:got_lo12:fn]\nret\n.data\n.globl ptr\nptr: .quad fn\n', 'aarch64-linux-gnu')
    dependency = obj('dependency', '.text\n.globl external\nexternal: ret\n', 'aarch64-linux-gnu')
    link(False, 'dependency.so', '-shared', dependency)
    image = link(False, 'canonical_fixed', '--export-dynamic', '--dynamic-linker=/lib/ld.so', '--no-as-needed', lib, 'dependency.so')
    assert symbols(image, True)['fn'][1] == 'FUNC'
    assert word(image, 'ptr', 8) == symbols(image, True)['fn'][0]

    # F2227: fixed i386 GOT words preserve the canonical stub address.
    for suffix in ['', 'X']:
        lib = obj('i386_got', f'.text\n.globl fn,_start\n.type fn,@gnu_indirect_function\nfn: ret\n_start: .byte 0x8b,0x83\n.long 0\n.reloc _start+2,R_386_GOT32{suffix},fn\nret\n', 'i386-linux-gnu')
        image = link(False, 'i386_got', lib)
        assert 'IRELATIVE' in run('readelf', '-rW', image)
        data = image.read_bytes()
        got = []
        stub = None
        for line in run('readelf', '-SW', image).splitlines():
            fields = line.split()
            if '.iplt' in fields:
                stub = int(fields[fields.index('PROGBITS')+1], 16)
            if '.got' in fields and 'PROGBITS' in fields:
                i = fields.index('PROGBITS')
                offset, size = (int(x, 16) for x in fields[i+2:i+4])
                got.extend(int.from_bytes(data[at:at+4], 'little') for at in range(offset, offset+size, 4))
        assert stub is not None and stub in got, (stub, got)
    print('F2227 i386 fixed GOT32/GOT32X')
