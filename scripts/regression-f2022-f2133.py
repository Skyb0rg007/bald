#!/usr/bin/env python3
"""Weak-symbol binding regressions. Usage: script path/to/bald."""
import ctypes
import os
import pathlib
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()
def run(*args):
    return subprocess.check_output([str(a) for a in args], stderr=subprocess.STDOUT, text=True, env={**os.environ, 'BALD_CACHE': 'off'})
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for driver in ['ld', 'ld.lld']:
        (root / driver).symlink_to(binary)
    def obj(name, text, arch='x86_64'):
        src = root / (name + '.s')
        src.write_text(text + '\n.section .note.GNU-stack,"",@progbits\n')
        out = src.with_suffix('.o')
        run('llvm-mc', '-triple='+arch, '-filetype=obj', src, '-o', out)
        return out
    serial = 0
    def link(*args, driver='ld'):
        global serial
        serial += 1
        out = root / str(serial)
        interp = ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2'] if '-pie' in args else []
        run(root / driver, *interp, *args, '-o', out)
        return out
    def rejected(*args, driver='ld'):
        try:
            link(*args, driver=driver)
        except subprocess.CalledProcessError:
            return
        raise AssertionError(('unexpected successful link', args))
    def rel(out):
        return run('readelf', '-rW', out)
    for arch, word in [('x86_64', '.quad'), ('i386', '.long'), ('aarch64', '.xword'), ('riscv64', '.quad')]:
        ref = obj('ref'+arch, '.text\n.globl _start\n_start: nop\n.data\n'+word+' hidden\n', arch)
        definition = obj('def'+arch, '.section .omit,"ae",@progbits\n.weak hidden\nhidden: '+word+' 17\n', arch)
        own = obj('own'+arch, '.data\n'+word+' hidden\n.section .omit,"ae",@progbits\n.weak hidden\nhidden: '+word+' 17\n', arch)
        for driver in ['ld', 'ld.lld']:
            assert 'hidden' in rel(link('-shared', own, driver=driver)), (arch, driver, 'F2022')
        real = obj('real'+arch, '.data\n.globl hidden\nhidden: '+word+' 42\n', arch)
        for order in [(ref, definition), (definition, ref)]:
            for flags in [[], ['-pie']]:
                out = link(*flags, *order, driver='ld.lld')
                assert 'hidden' not in rel(out), (arch, 'F2025')
                out = link('-shared', *order, real, driver='ld.lld')
                assert 'hidden' in rel(out), (arch, 'real winner')
    # Dropped providers cannot alter weak binding under nodynamic-undefined-weak.
    provider = obj('provider', '.globl wk\n.type wk,@function\nwk: ret\n')
    provider = link('-shared', provider)
    weak = obj('weak', '.weak wk\n.globl _start\n_start: call wk@PLT\n.data\n.quad wk\n')
    for output in [[], ['-pie'], ['-shared']]:
        for policy in [[], ['-z', 'dynamic-undefined-weak'], ['-z', 'nodynamic-undefined-weak']]:
            without = link(*output, *policy, weak)
            out = link(*output, *policy, weak, '--as-needed', provider)
            assert ('wk' in rel(out)) == ('wk' in rel(without)), ('F2028', output, policy)
    unrelated = link('-shared', obj('unrelated', '.globl other\nother: ret\n'))
    # Writable relative fields either settle weak symbols or retain symbolic records.
    for width, rtype in [('.long', 'PC32'), ('.quad', 'PC64')]:
        for got in ['', 'mov wk@GOTPCREL(%rip),%rax\n']:
            weak = obj('relative', '.weak wk\n.globl _start\n_start: '+got+'ret\n.data\n'+width+' wk-.\n')
            out = link('-pie', weak, unrelated)
            records = rel(out)
            assert (rtype in records) == bool(got), ('F2031', records)
        for section in ['.data', '.rodata', '.text']:
            data = obj('preempt', '.section .text.foo,"ax"\n.globl foo\nfoo: ret\n.section '+section+'\n'+width+' foo-.\n')
            if width == '.long' and section != '.data':
                rejected('-shared', data)
            else:
                out = link('-shared', data)
                assert rtype in rel(out), ('F2032', rel(out))
    # Code words force every view, including GOT entries, to zero in executables.
    for arch, text in [('x86_64', 'mov wk@GOTPCREL(%rip),%rax\n.quad wk'), ('i386', 'mov wk@GOT(%ebx),%eax\n.long wk')]:
        weak = obj('code'+arch, '.weak wk\n.globl _start\n_start: '+text+'\n', arch)
        other = link('-shared', obj('other'+arch, '.globl other\nother: ret\n', arch))
        for flags in [[], ['-pie'], ['-pie', '-z', 'dynamic-undefined-weak']]:
            out = link(*flags, weak, other)
            assert 'wk' not in rel(out), ('F2033', arch, rel(out))
    for arch in ['x86_64', 'aarch64', 'riscv64']:
        code = {'x86_64': 'call wk@PLT', 'aarch64': 'bl wk', 'riscv64': 'call wk'}[arch]
        strong = obj('strong'+arch, '.globl _start\n_start: '+code+'\n', arch)
        for flags in [['-E'], ['--export-dynamic-symbol=wk']]:
            out = link('-pie', '--unresolved-symbols=ignore-all', *flags, strong)
            assert 'wk' in rel(out), ('F2035', arch, rel(out))
        weak = obj('strict'+arch, '.weak wk\n.globl run\nrun: '+code+'\n', arch)
        for driver in ['ld', 'ld.lld']:
            for policy in ['report-all', 'ignore-in-shared-libs']:
                out = link('-shared', '--unresolved-symbols='+policy, weak, driver=driver)
                assert 'JUMP_SLOT' in rel(out), ('F2067', arch, driver, rel(out))
        dso = link('-shared', strong)
        link('-shared', '--no-allow-shlib-undefined', weak, dso)
        for strict in [['-z', 'defs'], ['--unresolved-symbols=report-all']]:
            rejected('-shared', '--no-allow-shlib-undefined', *strict, weak, dso)
    # Exercise the loader binding, not only the relocation table shape.
    implementation = obj('implementation', '.globl live_hook\n.type live_hook,@function\nlive_hook: mov $73,%eax; ret\n')
    implementation = link('-shared', implementation)
    ctypes.CDLL(str(implementation), mode=ctypes.RTLD_GLOBAL)
    caller = obj('caller', '.weak live_hook\n.globl run\n.type run,@function\nrun: jmp live_hook@PLT\n')
    for driver in ['ld', 'ld.lld']:
        library = link('-shared', '--unresolved-symbols=report-all', caller, driver=driver)
        assert ctypes.CDLL(str(library)).run() == 73, 'F2067 runtime'
    data = obj('live-data', '.data\n.globl live_data\nlive_data: .quad 91\n')
    data = link('-shared', data)
    ctypes.CDLL(str(data), mode=ctypes.RTLD_GLOBAL)
    accessor = obj('accessor', '.text\n.globl getp\ngetp: mov .Lp(%rip),%rax; ret\n.data\n.Lp: .quad live_data\n.section .omit,"ae",@progbits\n.weak live_data\nlive_data: .quad 1\n')
    library = ctypes.CDLL(str(link('-shared', accessor)))
    library.getp.restype = ctypes.POINTER(ctypes.c_long)
    assert library.getp().contents.value == 91, 'F2022 runtime'
    print('All weak-symbol regressions passed')
