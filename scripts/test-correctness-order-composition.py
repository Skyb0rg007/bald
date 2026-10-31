#!/usr/bin/env python3
"""Reference-backed regressions for F1844/F1862-64/F1870/F1876/F1896."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
reference_lld = os.environ.get('BALD_REFERENCE_LLD', '/workspace/tooling/llvm/usr/lib/llvm-22/bin/ld.lld')

def run(*args):
    return subprocess.check_output(list(map(str, args)), env=dict(os.environ, BALD_CACHE='off'), stderr=subprocess.PIPE)

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    Path('ld').symlink_to(binary)
    Path('ld.lld').symlink_to(binary)
    def assemble(name, source):
        Path(name+'.s').write_text(source)
        run('as', name+'.s', '-o', name+'.o')
        return name+'.o'
    start = assemble('start', '.globl _start\n.text\n_start: mov $60,%eax; xor %edi,%edi; syscall\n')
    count = 0
    def compare(objects, flags, section, lld=False):
        global count
        for linker, output in [(reference_lld if lld else '/usr/bin/ld', 'ref'), (str(Path('ld.lld' if lld else 'ld').absolute()), 'got')]:
            run(linker, *objects, *flags, '-o', output)
            run('objcopy', '--dump-section='+section+'='+output+'.bin', output, output+'.copy')
        assert Path('ref.bin').read_bytes() == Path('got.bin').read_bytes(), (objects, flags, section)
        count += 1
    for modern, legacy in [('init_array', 'ctors'), ('fini_array', 'dtors')]:
        for names in [[f'.{modern}.', f'.{modern}.00200', f'.{modern}'], [f'.{modern}.00000', f'.{legacy}.65535', f'.{modern}.00101'], [f'.{modern}.00101', f'.{legacy}.200', f'.{legacy}.x'], [f'.{modern}.00101', f'.{legacy}.200', f'.{legacy}.65536']]:
            obj = assemble('array', ''.join(f'.section {n},"aw"\n.quad {i+1}\n' for i, n in enumerate(names)))
            compare([start, obj], [], '.'+modern)
    debug = assemble('debug', ''.join(f'.section {n},"{flags}"\n.byte 17\n' for n, flags in [('.debug_line.foo',''),('.debug_line_end',''),('.debug_srcinfo',''),('.debug_sfnames',''),('.gnu_extab.extra','a')]))
    for policy in ['error', 'discard']:
        for section in ['.debug_line', '.debug_srcinfo', '.debug_sfnames', '.gnu_extab']:
            compare([start, debug], ['--orphan-handling='+policy], section)
    for begin, end in [('clang_rt.crtbegin-x.o','clang_rt.crtend-x.o'), ('crtbeginXY.o','crtend_foo.o'), ('crtbeginS.o','crtendS.o')]:
        objs = []
        for i, name in enumerate([begin, 'middle.o', end]):
            objs.append(assemble(name[:-2], f'.section .ctors,"aw"\n.quad {i+1}\n.section .ctors.100,"aw"\n.quad {i+11}\n'))
        compare([start, *objs], [], '.ctors', True)
    obj = assemble('ordered', ''.join(f'.section .rodata.{n},"a"\n.globl {n}\n{n}: .byte {i}\n' for i,n in enumerate(['a','b','c'],1)))
    Path('order').write_text('c\nb\n')
    for patterns in ['.rodata.a .rodata.b .rodata.c', 'SORT_BY_NAME(.rodata.*)', 'SORT_BY_INIT_PRIORITY(.rodata.*)']:
        Path('script').write_text('SECTIONS { .text : { *(.text) } .rodata : { *('+patterns+') } }')
        compare([start,obj], ['-T','script','--symbol-ordering-file=order'], '.rodata', True)
    arrays = [assemble('array'+n, f'.section .init_array,"aw"\n.globl {n}\n{n}: .quad {i}\n') for i,n in enumerate(['a','b','c'],1)]
    for patterns in ['.init_array .foo', 'SORT_BY_NAME(.init_array)', 'SORT_BY_INIT_PRIORITY(.init_array)']:
        Path('script').write_text('SECTIONS { .text : { *(.text) } .init_array : { KEEP(*('+patterns+')) } }')
        compare([start,*arrays], ['-T','script','--symbol-ordering-file=order'], '.init_array', True)
    for extra in [['--sort-section=name'], ['--sort-section=alignment'], ['--shuffle-sections=*=1'], ['--symbol-ordering-file=order'], ['--symbol-ordering-file=order', '--shuffle-sections=*=1']]:
        for mode in ['function','data','both']:
            run(Path('ld.lld').absolute(), start,obj,'--bp-compression-sort='+mode,*extra,'-o','got')
            run(Path('got').resolve())
            if '--symbol-ordering-file=order' in extra:
                run('objcopy', '-O', 'binary', '--only-section=.rodata', 'got', 'ordered.bin')
                assert Path('ordered.bin').read_bytes() == bytes([3, 2, 1]), (mode, extra)
            count += 1
    print(f'{count} ordering composition cases passed')
