#!/usr/bin/env python3
"""Focused ELF regressions; requires clang, objcopy, readelf and llvm-objdump on PATH."""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()

def run(*args):
    return subprocess.check_output([str(a) for a in args], stderr=subprocess.STDOUT,
                                   env={**os.environ, "BALD_CACHE": "off"}).decode()

with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for flavor in ('ld', 'ld.lld'):
        (root / flavor).symlink_to(binary)

    def asm(name, target, source):
        path = root / (name + '.s')
        path.write_text(source)
        obj = path.with_suffix('.o')
        run('clang', '-target', target, '-c', path, '-o', obj)
        return obj

    def link(name, *args, lld=False):
        out = root / name
        run(root / ('ld.lld' if lld else 'ld'), '--no-fork', '--threads=1', *args, '-o', out)
        return out

    def segments(path):
        data = path.read_bytes()
        endian = '<' if data[5] == 1 else '>'
        offset = struct.unpack_from(endian + 'Q', data, 32)[0]
        size, count = struct.unpack_from(endian + 'HH', data, 54)
        return [struct.unpack_from(endian + 'IIQQQQQQ', data, offset + i * size) for i in range(count)]

    def test_notes():
        note = asm('notes', 'x86_64-linux-gnu', '''.section .note.ro,"a",@note
    .balign 4
    .long 4,4,1
    .asciz "abc"
    .long 7
    .section .note.rw,"aw",@note
    .balign 4
    .long 4,4,2
    .asciz "xyz"
    .long 8
    ''')
        run('objcopy', '--remove-section=.text', note)
        for option in ('max-page-size', 'common-page-size'):
            image = link(option, note, '--entry=0', '-z', option + '=0x4000')
            ph = segments(image)
            notes = [p for p in ph if p[0] == 4]
            assert len(notes) == 2, ph
            for p in notes:
                assert any(q[0] == 1 and q[3] <= p[3] and p[3] + p[6] <= q[3] + q[6] for q in ph), ph
        placed = asm('placed-notes', 'x86_64-linux-gnu', '''.section .note.first,"a",@note
    .balign 4
    .long 4,4,1
    .asciz "abc"
    .long 7
    .section .note.second,"a",@note
    .balign 4
    .long 4,4,2
    .asciz "xyz"
    .long 8
    ''')
        run('objcopy', '--remove-section=.text', placed)
        image = link('placed-image', placed, '--entry=0', '--section-start=.note.second=0x410000')
        assert len([p for p in segments(image) if p[0] == 4]) == 2
        print('F1600: note segments remain inside LOADs, including explicit placements')


    def test_descriptors():
        ppc = asm('ppc', 'powerpc64-linux-gnu', '''.abiversion 1
    .section .opd,"aw"
    .p2align 3
    .globl foo, _start
    foo: .quad code,.TOC.@tocbase,0
    _start: .quad start,.TOC.@tocbase,0
    .text
    code: li 3,42
    blr
    start: bl myalias
    nop
    li 0,1
    sc
    ''')
        for expression in ('myalias = foo;', 'PROVIDE(myalias = foo);'):
            script = root / 'alias.ld'
            script.write_text(expression)
            image = link('ppc-image', ppc, script)
            dis = run('llvm-objdump', '-d', image)
            assert '<code>' in next(line for line in dis.splitlines() if '\tbl ' in line), dis
        print('F1601: untyped descriptor aliases branch to code')


    def test_gp():
        rv = asm('rv', 'riscv64-linux-gnu', '''.globl _start
    .text
    _start:
.option push
.option norelax
lla gp,__global_pointer$
.option pop
    call external
    ret
.globl getter
getter: lui a0,%hi(datum)
lw a0,%lo(datum)(a0)
ret
    .section .sdata,"aw"
datum: .word 3
    ''')
        lib = asm('rvlib', 'riscv64-linux-gnu', '.globl external\n.text\nexternal: ret\n')
        dso = link('rv.so', '-shared', lib)
        image = link('rv-image', rv, dso, '--dynamic-linker=/lib/ld-linux-riscv64-lp64d.so.1')
        syms = run('readelf', '--dyn-syms', '-W', image)
        gp = next(line for line in syms.splitlines() if '__global_pointer$' in line)
        assert gp.split()[4:7] == ['GLOBAL', 'DEFAULT', 'ABS'], gp
        dis = run('llvm-objdump', '-d', image)
        assert '(gp)' in dis, dis
        static = link('rv-static', rv, lib)
        assert 'There is no dynamic section' in run('readelf', '-dW', static)
        print('F1602: gp anchor is exported for rtld; gp relaxation remains enabled; static output stays static')


    def test_expression_demand():
        lib = asm('xlib', 'x86_64-linux-gnu', '.data\n.globl s0\n.type s0,@object\n.size s0,4\ns0: .long 7\n')
        dso = link('x.so', '-shared', lib)
        obj = asm('x', 'x86_64-linux-gnu', '''.weak s0
    .text
    .globl _start
    _start: mov $s0,%rax
    mov a0(%rip),%edi
    mov $60,%eax
    syscall
    ''')
        script = root / 'x.ld'
        script.write_text('a0 = s0 + 0;')
        for expression in ('--defsym=a0=s0', '--defsym=a0=s0+0', script):
            for forced in ((), ('-u', 's0')):
                image = link('x-image', obj, '--as-needed', dso, expression, *forced, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', lld=True)
                assert 'x.so' in run('readelf', '-dW', image)
                assert subprocess.run([image], check=False).returncode == 7
        weak = asm('weak-only', 'x86_64-linux-gnu', '''.weak s0
.text
.globl _start
_start: mov $s0,%rax
xor %edi,%edi
mov $60,%eax
syscall
''')
        image = link('weak-image', weak, '--as-needed', dso, lld=True)
        assert 'x.so' not in run('readelf', '-dW', image)
        print('F1603: expressions retain provider and exit 7; a plain weak reference drops it')

    failed = False
    for test in (test_notes, test_descriptors, test_gp, test_expression_demand):
        try:
            test()
        except (AssertionError, StopIteration, subprocess.CalledProcessError) as error:
            print(f"FAIL {test.__name__}: {error}")
            if isinstance(error, subprocess.CalledProcessError):
                print(error.output.decode())
            failed = True
    sys.exit(1 if failed else 0)
