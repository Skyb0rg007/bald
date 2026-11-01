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
    Path('main.c').write_text('__attribute__((section(".tag"),used)) long tag=7; extern char zz[] __attribute__((weak)); int main(void){return tag!=7 || (CHECK_ZZ && (unsigned long)zz!=2);}')
    run('gcc', '-fPIE', '-DCHECK_ZZ=1', '-c', 'main.c', '-o', 'main-nopie.o')
    run('gcc', '-fPIE', '-DCHECK_ZZ=0', '-c', 'main.c', '-o', 'main-pie.o')
    for mode in ['-no-pie', '-pie']:
        for order in itertools.permutations(['pm.ld', 'a.ld', '--defsym=zz=2']):
            flags = ['-Wl,' + arg if arg.startswith('--') else arg for arg in order]
            for driver, out in arms(root / 'ld'):
                prefix = [] if driver == 'ld' else ['-B' + str(root) + '/']
                run('gcc', *prefix, mode, 'main-nopie.o' if mode == '-no-pie' else 'main-pie.o', *flags, '-o', out)
                assert symbols(out)['zz'] == 2
                run(root / out)
    # The parser must apply rules discovered after -T, including nested INCLUDEs.
    Path('top.ld').write_text('INCLUDE before.ld\nSECTIONS { INCLUDE body.ld }\nINCLUDE after.ld')
    Path('before.ld').write_text('before = 1; INCLUDE nested.ld')
    Path('nested.ld').write_text('nested = 2;')
    Path('body.ld').write_text('.text 0x600000 : { *(.text) }')
    Path('after.ld').write_text('after = 3;')
    Path('before-new.ld').write_text('before = 11; INCLUDE nested.ld')
    Path('nested-new.ld').write_text('nested = 22;')
    Path('body-new.ld').write_text('.text 0x700000 : { *(.text) }')
    Path('after-new.ld').write_text('after = 33;')
    rules = [f'{n}.ld={n}-new.ld' for n in ['before', 'body', 'after', 'nested']]
    Path('remaps').write_text('\n'.join(rules))
    readers = [] if reference_only else [root / 'ld.lld']
    if os.environ.get('BALD_REFERENCE_LLD'):
        readers.insert(0, Path(os.environ['BALD_REFERENCE_LLD']).resolve())
    for opts in [[f'--remap-inputs={r}' for r in rules], ['--remap-inputs-file=remaps']]:
        for reader in readers:
            prefix = ['-flavor', 'gnu'] if reader.name == 'rust-lld' else []
            run(reader, *prefix, '-T', 'top.ld', 'elf.o', *opts, '-o', 'mapped')
            s = symbols('mapped')
            assert [s[n] for n in ['before', 'nested', 'after', '_start']] == [11, 22, 33, 0x700000]
    # Search first, remap the resolved spelling once, and retain logical source
    # names when an applied root script must be reopened for deferred inputs.
    Path('lib').mkdir()
    for name, address in [('root.ld', 0x600000), ('new-root.ld', 0x700000),
                          ('leaf.ld', 0x600000), ('new-leaf.ld', 0x700000)]:
        Path('lib', name).write_text(f'SECTIONS {{ .text {address} : {{ *(.text) }} }}')
    Path('search.ld').write_text('INCLUDE leaf.ld')
    Path('search-dir.ld').write_text('SEARCH_DIR(lib) INCLUDE leaf.ld')
    for name, address, obj in [('chain-original.ld', 0x600000, 'missing-old.o'),
                               ('chain-mid.ld', 0x700000, 'elf.o'),
                               ('chain-last.ld', 0x800000, 'missing-last.o')]:
        Path(name).write_text(f'INPUT({obj}) OUTPUT(mapped) SECTIONS {{ .text {address} : {{ *(.text) }} }}')
    cases = [
        (['-L', 'lib', '-T', 'root.ld', '--remap-inputs=lib/root.ld=lib/new-root.ld', 'elf.o'], 0x700000),
        (['-L', 'lib', '-T', 'root.ld', '--remap-inputs=root.ld=lib/new-root.ld', 'elf.o'], 0x600000),
        (['-L', 'lib', '-T', 'search.ld', '--remap-inputs=lib/leaf.ld=lib/new-leaf.ld', 'elf.o'], 0x700000),
        (['-L', 'lib', '-T', 'search.ld', '--remap-inputs=leaf.ld=lib/new-leaf.ld', 'elf.o'], 0x600000),
        (['-T', 'search-dir.ld', '--remap-inputs=lib/leaf.ld=lib/new-leaf.ld', 'elf.o'], 0x700000),
        (['-L', 'lib', '--default-script=root.ld', '--remap-inputs=lib/root.ld=lib/new-root.ld', 'elf.o'], 0x700000),
        (['-T', 'chain-original.ld', '--remap-inputs=chain-original.ld=chain-mid.ld',
          '--remap-inputs=chain-mid.ld=chain-last.ld'], 0x700000),
    ]
    Path('mem-old.ld').write_text('MEMORY { OLD : ORIGIN = 0x600000, LENGTH = 0x10000 }')
    Path('mem-new.ld').write_text('MEMORY { RAM : ORIGIN = 0x700000, LENGTH = 0x10000 }')
    Path('mem-use.ld').write_text('SECTIONS { .text ORIGIN(RAM) : { *(.text) } >RAM .tag : { *(.tag) } >RAM }')
    cases.append((['mem-old.ld', '-T', 'mem-use.ld', '--remap-inputs=mem-old.ld=mem-new.ld', 'elf.o'], 0x700000))
    Path('missing-include.ld').write_text('INCLUDE missing.ld')
    failures = [
        ['-T', 'missing.ld', '--remap-inputs=missing.ld=lib/new-root.ld', 'elf.o'],
        ['-T', 'missing-include.ld', '--remap-inputs=missing.ld=lib/new-root.ld', 'elf.o'],
        ['-T', 'lib/root.ld', '--default-script=lib/new-root.ld',
         '--remap-inputs=lib/new-root.ld=absent.ld', 'elf.o'],
    ]
    for reader in readers:
        prefix = ['-flavor', 'gnu'] if reader.name == 'rust-lld' else []
        for options, address in cases:
            run(reader, *prefix, *options, '-o', 'mapped')
            assert symbols('mapped')['_start'] == address, (str(reader), options)
        for options in failures:
            result = subprocess.run(list(map(str, [reader, *prefix, *options, '-o', 'mapped'])), capture_output=True)
            assert result.returncode != 0, (str(reader), options)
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
            tabs = re.findall(r'\d+\s+\.tab\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', sections)
            assert len(tabs) == 2, sections
            assert s['sz'] == int(tabs[0][0], 16)
            assert s['ad'] == int(tabs[0][1], 16)
            assert s['ts'] == int(tabs[1][1], 16) and s['te'] - s['ts'] == 4, s
            data = Path(out).read_bytes()
            for row, expected in zip(tabs, [bytes([1, 2, 3, 4]), (0x55).to_bytes(4, 'little')]):
                offset = int(row[2], 16)
                assert data[offset:offset + 4] == expected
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
