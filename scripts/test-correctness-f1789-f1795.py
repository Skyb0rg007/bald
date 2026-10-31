#!/usr/bin/env python3
"""Focused ELF regressions for the F1789–F1795 correctness batch."""
import os
from pathlib import Path
import subprocess
import tempfile

BINARY = Path(os.environ.get('BALD', 'target/debug/bald')).resolve()

def run(*args, ok=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert (p.returncode == 0) == ok, (args, p.stdout, p.stderr)
    return p.stdout + p.stderr

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    for name in ['ld', 'ld.lld']:
        (root / name).symlink_to(BINARY)
    def obj(name, text):
        source = root / (name + '.s')
        source.write_text(text)
        output = root / (name + '.o')
        run('as', str(source), '-o', str(output))
        return str(output)
    def link(lld, *args, ok=True):
        output = str(root / 'out')
        run(str(root / ('ld.lld' if lld else 'ld')), *args, '-o', output, ok=ok)
        return output
    weak = obj('weak', '.globl _start\n_start: ret\n.data\n.weak optional\n.symver optional,optional@VA\n.quad optional\n')
    link(False, weak)
    link(True, weak, ok=False)
    link(False, '-pie', weak, ok=False)
    real = obj('real', '.globl _start,__real_f\n_start: call __real_f\n__real_f: ret\n')
    link(True, '--wrap=f', real)
    caller = obj('caller', '.globl _start\n_start: call f\n')
    wrapper = obj('wrapper', '.weak __real_f\n.globl __wrap_f\n__wrap_f: call __real_f\nret\n')
    a = obj('a', '.globl f\nf: ret\n')
    b = obj('b', '.globl f\nf: nop\nret\n')
    out = link(True, '--wrap=f', caller, wrapper, a, b)
    assert ' W f\n' in run('nm', out)
    out = link(True, '--wrap=f', '--defsym=f=123', caller, wrapper)
    symbols = run('nm', out)
    assert '000000000000007b A __wrap_f' in symbols, symbols
    assignment = root / 'assign.t'
    for text in ['f = 123;', 'HIDDEN(f = 123);', 'PROVIDE(f = 123);']:
        assignment.write_text(text)
        out = link(True, '--wrap=f', caller, wrapper, str(assignment))
        symbols = run('nm', out)
        assert '000000000000007b a __wrap_f' in symbols.lower(), (text, symbols)
    single = link(True, '--wrap=f', caller, wrapper, a)
    assert ' W f\n' in run('nm', single)
    earlier = obj('earlier', '.globl _start\n_start: ret\n.data\n.quad xa\n')
    later = obj('later', '.data\n.globl xa\nxa: .quad 1\n')
    script = root / 'provide.t'
    script.write_text('PROVIDE(xa = 0x1234);')
    out = link(False, earlier, str(script), later)
    assert '0000000000001234 A xa' in run('nm', out)
    out = link(False, earlier, later, str(script))
    assert ' D xa' in run('nm', out)
    member = obj('member', '.globl arm\narm: ret\n.data\n.weak xa\nxa: .quad 1\n')
    archive = str(root / 'liba.a')
    run('ar', 'rcs', archive, member)
    out = link(False, earlier, str(script), archive, '-u', 'arm')
    assert '0000000000001234 A xa' in run('nm', out)
    funcs = obj('funcs', '.globl altf,t\naltf: ret\nt: call f@PLT\nret\n.type altf,@function\n')
    for flag in ['-Bsymbolic-functions', '-Bsymbolic-non-weak-functions']:
        out = link(True, '-shared', flag, '--defsym=f=altf', funcs)
        assert 'JUMP_SLOT' in run('readelf', '-rW', out)
    source = root / 'types.cc'
    source.write_text('struct S { int a; }; int f(S *s) { return s->a; }')
    typed = str(root / 'types.o')
    run('clang++', '-g', '-gpubnames', '-fdebug-types-section', '-c', str(source), '-o', typed)
    link(True, '--debug-names', '-e', '_Z1fP1S', typed)
    print('F1789–F1795 ELF regressions passed')
