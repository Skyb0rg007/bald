#!/usr/bin/env python3
"""Reference regressions for F2198/F2199/F2200/F2205/F2219."""
import itertools
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
reference_only = "--reference-only" in sys.argv
def arms(candidate):
    return [("ld", "ref")] if reference_only else [("ld", "ref"), (candidate, "cand")]

def run(*args):
    p = subprocess.run(list(map(str, args)), capture_output=True, text=True)
    assert p.returncode == 0, f'{args}: {p.stderr}'
    return p.stdout

def symbols(path):
    return {name: int(value, 16) for value, _, name in
            (line.split() for line in run('nm', path).splitlines() if len(line.split()) == 3)}

with tempfile.TemporaryDirectory(prefix='bald-script-composition-') as temp:
    os.chdir(temp)
    root = Path(temp)
    for alias in ['ld', 'ld.lld']:
        (root / alias).symlink_to(binary)
    Path('elf.s').write_text('.globl _start\n.text\n_start: ret\n.section .tag,"aw"\n.quad 7\n')
    run('clang', '-c', 'elf.s', '-o', 'elf.o')
    Path('pm.ld').write_text('SECTIONS { .mine : { *(.tag) } }')
    Path('a.ld').write_text('yy = 4;')
    for order, body in itertools.product(itertools.permutations(['pm.ld', 'a.ld', '--defsym=zz=.']), ['*(.tag)', 'BYTE(9) *(.tag)', 'marker = .; *(.tag)']):
        Path('pm.ld').write_text('SECTIONS { .mine : { ' + body + ' } }')
        for mode in ['-no-pie', '-pie']:
            for driver, out in arms(root / 'ld'):
                run(driver, mode, 'elf.o', *order, '-o', out)
                assert symbols(out)['zz'] == 0, (order, symbols(out))
                assert '.mine' in run('objdump', '-h', out)
                assert re.search(r'LOAD\s+0x0+\s+0x', run('readelf', '-lW', out)), (str(driver), mode, order, body, run('readelf', '-lW', out))
    # Outer dot writes and forward section aliases retain their own history.
    Path('pm.ld').write_text('SECTIONS { .mine : { marker = .; *(.tag) } }')
    Path('dot.ld').write_text('. = 0x30; yy = .;')
    for options, expected in [(['pm.ld', 'dot.ld', '--defsym=zz=.'], 0x30),
                              (['--defsym=zz=.', 'pm.ld', 'dot.ld'], 0)]:
        for driver, out in arms(root / 'ld'):
            run(driver, 'elf.o', *options, '-o', out)
            assert symbols(out)['zz'] == expected, (str(driver), options, symbols(out))
    for driver, out in arms(root / 'ld'):
        run(driver, 'elf.o', 'pm.ld', '--defsym=zz=marker', '-o', out)
        s = symbols(out)
        assert s['zz'] == s['marker']
    # Exercise the PT_PHDR/header-LOAD contract through the compiler driver too.
    Path('main.c').write_text('__attribute__((section(".tag"),used)) long tag=7; int main(void){return tag!=7;}')
    run('gcc', '-fPIE', '-c', 'main.c', '-o', 'main.o')
    for mode in ['-no-pie', '-pie']:
        for order in itertools.permutations(['pm.ld', 'a.ld', '--defsym=zz=2']):
            flags = ['-Wl,' + arg if arg.startswith('--') else arg for arg in order]
            for driver, out in arms(root / 'ld'):
                prefix = [] if driver == 'ld' else ['-B' + str(root) + '/']
                run('gcc', *prefix, mode, 'main.o', *flags, '-o', out)
                run(root / out)
    # The parser must apply rules discovered after -T, including nested INCLUDEs.
    Path('top.ld').write_text('INCLUDE before.ld\nSECTIONS { INCLUDE body.ld }\nINCLUDE after.ld')
    Path('before-new.ld').write_text('before = 11; INCLUDE nested.ld')
    Path('nested-new.ld').write_text('nested = 22;')
    Path('body-new.ld').write_text('.text 0x700000 : { *(.text) }')
    Path('after-new.ld').write_text('after = 33;')
    rules = [f'{n}.ld={n}-new.ld' for n in ['before', 'body', 'after', 'nested']]
    Path('remaps').write_text('\n'.join(rules))
    for opts in ([] if reference_only else [[f'--remap-inputs={r}' for r in rules], ['--remap-inputs-file=remaps']]):
        run(root / 'ld.lld', '-T', 'top.ld', 'elf.o', *opts, '-o', 'mapped')
        s = symbols('mapped')
        assert [s[n] for n in ['before', 'nested', 'after', '_start']] == [11, 22, 33, 0x700000]
    for target, emulation, base in [('x86_64-w64-windows-gnu', 'i386pep', 0x140000000),
                                     ('i686-w64-windows-gnu', 'i386pe', 0x400000)]:
        Path('pe.s').write_text('.text\n.globl entry\nentry: ret\n.section .aa,"dr"\n.byte 1,2,3,4\n.data\n.byte 8\n')
        run('clang', '--target='+target, '-c', 'pe.s', '-o', 'pe.o')
        # GNU 2.44 strips unrepresentable section-relative zero symbols on PE64.
        # ABSOLUTE exposes the same outer dot value on both PE emulations.
        Path('implicit.ld').write_text('qv = ABSOLUTE(.); pv = ABSOLUTE(. + 0x20); av = ABSOLUTE(ALIGN(16));')
        Path('repeat.ld').write_text(f'SECTIONS {{ . = {base + 0x1000}; .text : {{ *(.text) }} .tab : {{ *(.aa) }} .data : {{ *(.data) }} .tab : {{ ts = .; LONG(0x55) te = .; }} }} sz = SIZEOF(.tab); ad = ADDR(.tab);')
        for driver, out in arms(root / 'ld'):
            run(driver, '-m', emulation, '--entry=entry', 'pe.o', 'implicit.ld', '-o', out)
            s = symbols(out)
            assert [s[n] for n in ['qv', 'pv', 'av']] == [0, 32, 0], s
            run(driver, '-m', emulation, '--entry=entry', '-T', 'repeat.ld', 'pe.o', '-o', out)
            s = symbols(out)
            sections = run('objdump', '-h', out)
            tabs = re.findall(r'\d+\s+\.tab\s+([0-9a-f]+)\s+([0-9a-f]+)', sections)
            assert len(tabs) == 2, sections
            assert s['sz'] == int(tabs[0][0], 16)
            assert s['ad'] == int(tabs[0][1], 16)
            assert s['ts'] == int(tabs[1][1], 16) and s['te'] - s['ts'] == 4, s
            for fragment, name, count in [
                ('SECTIONS { .myd : { LONG(1) } .myd : { LONG(2) } } INSERT AFTER .data;', '.myd', 2),
                ('SECTIONS { .data : { LONG(5) } } INSERT AFTER .data;', '.data', 2),
                ('SECTIONS { .data : { d2s = .; LONG(5) } } INSERT AFTER .bss;', '.data', 2),
            ]:
                Path('insert.ld').write_text(fragment)
                run(driver, '-m', emulation, '--entry=entry', '-T', 'insert.ld', 'pe.o', '-o', out)
                headers = run('objdump', '-h', out)
                assert len(re.findall(r'\d+\s+' + re.escape(name) + r'\s+', headers)) == count, headers
        if not reference_only:
            Path('plain-implicit.ld').write_text('qv = .; pv = . + 0x20; av = ALIGN(16);')
            run(root / 'ld', '-m', emulation, '--entry=entry', 'pe.o', 'plain-implicit.ld', '-o', 'plain.exe')
            s = symbols('plain.exe')
            assert [s[n] for n in ['qv', 'pv', 'av']] == [0, 32, 0], s

print('script composition: all reference regressions passed')
