#!/usr/bin/env python3
"""Cross-target ELF scan/apply regressions; pass the newly built bald binary."""
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()

def run(*args, ok=True):
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if ok:
        assert p.returncode == 0, (args, p.stderr)
    return p

def sections(path):
    d = path.read_bytes()
    e = '<' if d[5] == 1 else '>'
    elf64 = d[4] == 2
    off = struct.unpack_from(e+('Q' if elf64 else 'I'), d, 40 if elf64 else 32)[0]
    n, names = struct.unpack_from(e+'HH', d, 60 if elf64 else 48)
    headers = [struct.unpack_from(e+('IIQQQQIIQQ' if elf64 else 'IIIIIIIIII'), d, off+i*(64 if elf64 else 40)) for i in range(n)]
    h = headers[names]
    strings = d[h[4]:h[4]+h[5]]
    return {strings[h[0]:].split(b'\0')[0].decode(): (h, d[h[4]:h[4]+h[5]]) for h in headers}

with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)
    gnu, lld = root/'ld', root/'ld.lld'
    gnu.symlink_to(binary)
    lld.symlink_to(binary)
    def obj(target, source, name='a'):
        src, out = root/(name+'.s'), root/(name+'.o')
        src.write_text(source)
        run('clang', '--target='+target, '-c', src, '-o', out)
        return out
    def link(driver, inputs, *flags, ok=True):
        out = root/'out'
        p = run(driver, '--no-fork', '--threads=1', *flags, *inputs, '-o', out, ok=ok)
        return out, p

    # Every conditional branch family must reach the absolute-symbol check.
    for target, source in [
        ('aarch64-linux-gnu', 'b.eq absym\ncbz x0,absym\ntbz x0,0,absym'),
        ('aarch64-linux-gnu', '.word absym@PLT - .'),
        ('loongarch64-linux-gnu', 'beq $a0,$a1,absym'),
        ('powerpc64le-linux-gnu', '.abiversion 2\nbeq absym\nnop'),
        ('loongarch64-linux-gnu', 'beqz $a0,absym')]:
        a = obj(target, '.globl _start\n_start:\n'+source+'\n')
        absolute = obj(target, '.globl absym\nabsym=0x1234\n', 'absolute')
        _, p = link(lld, [a, absolute], '-pie', ok=False)
        assert p.returncode and 'absolute' in p.stderr, p.stderr

    a = obj('aarch64-linux-gnu', '.globl _start\n_start: ret\n')
    out, _ = link(lld, [a])
    assert '.note.gnu.property' not in sections(out)

    # GNU accepts absolute lo12 constants, including script assignments.
    a = obj('aarch64-linux-gnu', '.globl _start\n_start: add x0,x0,:lo12:sz\nldr x1,[x0,:lo12:sz]\nret\n')
    out, _ = link(gnu, [a], '-shared', '--defsym=sz=16')
    assert struct.unpack_from('<I', sections(out)['.text'][1])[0] == 0x91004000

    # i386 narrow script fields are resolved after assignments, while moving
    # section values still fail in a PIC output.
    a = obj('i386-linux-gnu', '.globl _start\n_start: nop\n.data\n.short sz\n.byte small\n')
    out, _ = link(gnu, [a], '-m', 'elf_i386', '-shared', '--defsym=sz=4660', '--defsym=small=42')
    assert run('objdump', '-s', '-j', '.data', out).stdout.find('34122a') >= 0

    for target, emulation, big in [('aarch64_be-linux-gnu', 'aarch64linux', True), ('powerpc64-linux-gnu', 'elf64lppc', True), ('aarch64-linux-gnu', 'aarch64linuxb', False), ('powerpc64le-linux-gnu', 'elf64ppc', False)]:
        a = obj(target, '.globl _start\n_start: nop\n')
        out, _ = link(gnu, [a], '-m', emulation, '-EB' if big else '-EL')
        assert out.read_bytes()[5] == (2 if big else 1)

    # Symbolic RELA places contain A, regardless of the link-time definition.
    for target in ['aarch64-linux-gnu', 'riscv64-linux-gnu']:
        a = obj(target, '.text\n.globl f\n.type f,@function\nf: ret\n.data\n.quad f+7\n')
        out, _ = link(lld, [a], '-shared', '--apply-dynamic-relocs')
        assert struct.unpack_from('<Q', sections(out)['.data'][1])[0] == 7

    # A jump may borrow a PLT created by a call, but cannot create one itself.
    a = obj('riscv64-linux-gnu', '.globl f\n.type f,@function\nf: ret\n.globl g\ng: call f\nj f\n')
    link(gnu, [a], '-shared')
    a = obj('riscv64-linux-gnu', '.globl f\n.type f,@function\nf: ret\n.globl g\ng: j f\n')
    _, p = link(gnu, [a], '-shared', ok=False)
    assert p.returncode, 'jump without PLT accepted'
    link(gnu, [a], '-pie', '-e', 'g')
    link(gnu, [a], '-shared', '-Bsymbolic')
    link(gnu, [a], '-shared', '-Bsymbolic-functions')

    d = obj('riscv64-linux-gnu', '.globl f\n.type f,@function\nf: ret\n', 'rvprovider')
    lib = root/'librv.so'
    run(gnu, '--no-fork', '-shared', d, '-o', lib)
    a = obj('riscv64-linux-gnu', '.globl _start\n_start: call f\nj f\n')
    link(gnu, [a, lib], '-pie')
    a = obj('riscv64-linux-gnu', '.globl _start\n_start: j f\n')
    _, p = link(gnu, [a, lib], '-pie', ok=False)
    assert p.returncode, 'import jump without PLT accepted'

    for target in ['riscv32-linux-gnu', 'riscv64-linux-gnu']:
        a = obj(target, '.option norvc\n.globl f,g\n.protected f\n.type f,@function\nf: ret\ng: .reloc .,R_RISCV_JAL,f\n.word 0xef\n')
        link(gnu, [a], '-shared')

    # PPC64 conditional calls use the same TOC restoration as REL24 calls.
    d = obj('powerpc64le-linux-gnu', '.abiversion 2\n.globl f\n.type f,@function\nf: blr\n', 'd')
    lib = root/'libd.so'
    run(lld, '--no-fork', '-shared', d, '-o', lib)
    a = obj('powerpc64le-linux-gnu', '.abiversion 2\n.globl _start\n_start: beq f\nnop\n')
    out, _ = link(lld, [a, lib])
    assert struct.pack('<I', 0xe8410018) in sections(out)['.text'][1]
    # Ordinary GOT data must not be swapped again with the combined PLT GOT.
    a = obj('armeb-linux-gnueabi', '.syntax unified\n.arm\n.text\n.globl f\n.type f,%function\nf: bl ext\nbx lr\n.word local(GOT)\n.data\n.hidden local\n.globl local\nlocal: .word 42\n')
    provider = obj('armeb-linux-gnueabi', '.syntax unified\n.arm\n.globl ext\n.type ext,%function\next: bx lr\n', 'armprovider')
    lib = root/'libarm.so'
    run(gnu, '--no-fork', '-shared', '-EB', '--be8', provider, '-o', lib)
    out, _ = link(gnu, [a, lib], '-EB', '--be8', '-e', 'f')
    local = int(next(l.split()[0] for l in run('nm', out).stdout.splitlines() if l.endswith(' local')), 16)
    assert struct.pack('>I', local) in sections(out)['.got'][1]

    a = obj('riscv64-linux-gnu', '.option norvc\n.globl f\n.type f,@function\nf: ret\n.globl g\ng: call f\n.globl cond\ncond: .word 0x00051063\n.reloc cond,R_RISCV_BRANCH,f\nret\n')
    out, _ = link(gnu, [a], '-shared')
    syms = {l.split()[-1]: int(l.split()[0],16) for l in run('nm', out).stdout.splitlines() if len(l.split()) == 3}
    h, text = sections(out)['.text']
    insn = struct.unpack_from('<I', text, syms['cond']-h[3])[0]
    imm = ((insn>>31)<<12) | (((insn>>7)&1)<<11) | (((insn>>25)&63)<<5) | (((insn>>8)&15)<<1)
    if imm & 4096: imm -= 8192
    assert syms['cond'] + imm == syms['f']

    # Normalize complete REL tables, including validation, on RELA targets.
    for target in ['aarch64-linux-gnu', 'riscv64-linux-gnu']:
        a = obj(target, '.text\n.globl _start\n_start: ret\n.data\n.quad _start+7\n')
        raw = bytearray(a.read_bytes())
        shoff = struct.unpack_from('<Q',raw,40)[0]
        count = struct.unpack_from('<H',raw,60)[0]
        for i in range(count):
            pos = shoff + 64*i
            h = struct.unpack_from('<IIQQQQIIQQ',raw,pos)
            if h[1] != 4: continue
            th = struct.unpack_from('<IIQQQQIIQQ',raw,shoff+64*h[7])
            rows = []
            for j in range(h[5]//24):
                off,info,addend = struct.unpack_from('<QQq',raw,h[4]+24*j)
                struct.pack_into('<q',raw,th[4]+off,addend)
                rows.append(struct.pack('<QQ',off,info))
            table = b''.join(rows)
            raw[h[4]:h[4]+len(table)] = table
            struct.pack_into('<I',raw,pos+4,9)
            struct.pack_into('<Q',raw,pos+32,len(table))
            struct.pack_into('<Q',raw,pos+56,16)
        a.write_bytes(raw)
        out, _ = link(lld,[a])
        start = int(next(l.split()[0] for l in run('nm',out).stdout.splitlines() if l.endswith(' _start')),16)
        assert struct.unpack_from('<Q',sections(out)['.data'][1])[0] == start+7
print('ELF target rule regressions passed')
