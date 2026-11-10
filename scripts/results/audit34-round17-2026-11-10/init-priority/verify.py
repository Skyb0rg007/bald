#!/usr/bin/env python3
"""Native LLD init/fini priority reference controls. Source round16-env.sh first."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--bald', required=True, type=Path)
p.add_argument('--reference', type=Path, default=Path('/workspace/bald/target/reference-lld/a4af03bf3aa012ec/ld.lld'))
p.add_argument('--allow-known-bugs', action='store_true')
a = p.parse_args()
fixtures = Path(__file__).resolve().parent
env = dict(os.environ, BALD_CACHE='0')

def run(command):
    result = subprocess.run([str(x) for x in command], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert result.returncode == 0, (command, result.returncode, result.stdout, result.stderr)
    return result.stdout

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

print('Candidate:', a.bald.resolve(), 'sha256='+digest(a.bald))
print('Reference:', run([a.reference, '--version']).strip())
print('Compiler:', run(['gcc', '--version']).splitlines()[0])
print('Full-script fixture: GNU ld 2.44 default script with four init/fini priority SORT wrappers and unsupported NEXT_SECTION alignment removed.')
mismatches = []
with tempfile.TemporaryDirectory(prefix='round17-init-priority-') as tmp:
    root = Path(tmp)
    for label, target in [('bald', a.bald), ('lld', a.reference)]:
        directory = root / label
        directory.mkdir()
        (directory / 'ld.lld').symlink_to(target.resolve())
        if label == 'bald':
            (directory / 'ld').symlink_to(target.resolve())
    source = fixtures / 'constructors.c'
    filler = root / 'padding.s'
    filler.write_text(''.join(f'.section .priority_padding{i},""\n' for i in range(8192)))
    run(['gcc', '-c', filler, '-o', root/'padding.o'])
    for line in run(['readelf', '-h', root/'padding.o']).splitlines():
        if 'Number of section headers:' in line:
            print('Parallel-bin filler:', line.strip(), '(threshold 8192)')
    cases = []
    ow = 'OVERWRITE_SECTIONS { .foo : { *(.foo) } }\n'
    cases.append(('plain', '-no-pie', '', 'abcd|CBA\n', 1))
    for threads in [1, 4]:
        for mode in ['-no-pie', '-pie', '-static']:
            cases.append(('ow'+mode+str(threads), mode, ow, 'abcd|CBA\n', threads))
    for label, script, expected in [
        ('wildcard', 'OVERWRITE_SECTIONS { .init_array : { *(.init_array.*) *(.init_array) } .fini_array : { *(.fini_array.*) *(.fini_array) } }', 'abcd|CBA\n'),
        ('none', 'OVERWRITE_SECTIONS { .init_array : { *(SORT_NONE(.init_array.*)) *(.init_array) } }', 'abcd|CBA\n'),
        ('sort', 'OVERWRITE_SECTIONS { .init_array : { *(SORT_BY_INIT_PRIORITY(.init_array.*)) *(.init_array) } }', 'abcd|CBA\n'),
        ('reverse', 'OVERWRITE_SECTIONS { .init_array : { *(REVERSE(.init_array.*)) *(.init_array) } }', 'abcd|CBA\n'),
        ('groups', 'OVERWRITE_SECTIONS { .init_array : { *(.init_array.00300) *(.init_array.00101) *(.init_array.00200) *(.init_array) } }', 'cabd|CBA\n'),
        ('insert', 'SECTIONS { .init_array : { *(.init_array.*) *(.init_array) } } INSERT BEFORE .fini_array;', 'abcd|CBA\n'),
        ('assignment', 'answer = 1;', 'abcd|CBA\n'),
        ('full-unsorted', (fixtures/'full-no-priority.ld').read_text(), 'cabd|A\nCB'),
    ]:
        cases.append((label, '-no-pie', script, expected, 1))
    full_sorted = (fixtures/'full-no-priority.ld').read_text()
    for name in ['.init_array', '.fini_array', '.ctors', '.dtors']:
        full_sorted = full_sorted.replace(' '+name+'.* ', 'SORT_BY_INIT_PRIORITY('+name+'.*)')
    cases.append(('full-sorted', '-no-pie', full_sorted, 'abcd|CBA\n', 1))
    for label, mode, script, expected, threads in cases:
        path = root/(label+'.ld')
        path.write_text(script)
        for linker in ['lld', 'bald']:
            output = root/(linker+'-'+label)
            flags = ['-Wl,--threads='+str(threads)]
            if script:
                flags.append('-Wl,-T,'+str(path))
            if threads == 4:
                flags.append(str(root/'padding.o'))
            run(['gcc', '-O1', '-w', '-fuse-ld=lld', '-B'+str(root/linker)+'/', source, mode, *flags, '-o', output])
            got = run([output])
            print(label, linker, repr(got), flush=True)
            if got != expected:
                assert linker == 'bald' and a.allow_known_bugs, (label, linker, got, expected)
                mismatches.append((label, got, expected))
    host = root/'host.c'
    host.write_text('#include <stdio.h>\n#include <dlfcn.h>\nint main(int n,char**v){void*h=dlopen(v[1],RTLD_NOW);if(!h){puts(dlerror());return 2;}putchar(\'|\');dlclose(h);return 0;}\n')
    run(['gcc', host, '-ldl', '-o', root/'host'])
    path = root/'module.ld'
    path.write_text(ow)
    for linker in ['lld', 'bald']:
        module = root/('module-'+linker+'.so')
        run(['gcc','-O1','-w','-fPIC','-shared','-fuse-ld=lld','-B'+str(root/linker)+'/',source,'-Wl,-T,'+str(path),'-o',module])
        got = run([root/'host', module])
        print('shared-dlopen', linker, repr(got), flush=True)
        if got != 'abcd|CBA\n':
            assert linker == 'bald' and a.allow_known_bugs
            mismatches.append(('shared-dlopen', got, 'abcd|CBA\n'))
    # GNU full-SECTIONS behavior is preserved by the LLD-only distinction.
    for linker, flags in [('gnu', []), ('bald-gnu', ['-B'+str(root/'bald')+'/'])]:
        out = root/linker
        if linker == 'gnu':
            out = root/'gnu-full'
        else:
            out = root/'bald-gnu-full'
        run(['gcc', '-O1', '-w', *flags, source, '-no-pie', '-Wl,-T,'+str(fixtures/'full-no-priority.ld'), '-o', out])
        got = run([out])
        print('gnu-full-unsorted', linker, repr(got), flush=True)
        assert got == 'cabd|A\nCB'
    # Metadata-only legacy list fixtures keep signed sentinels and source clauses.
    for label, text in [
        ('lists', '.text\n.globl _start\n_start: ret\n'+''.join(f'.section {name},"aw",@progbits\n.quad {value}\n' for prefix in ['.ctors','.dtors'] for name,value in [(prefix+'.65335',200),(prefix+'.65434',101),(prefix+'.65235',300),(prefix,65535)])),
        ('crtbegin', '.section .ctors,"aw",@progbits\n.quad -1\n.section .dtors,"aw",@progbits\n.quad -1\n'),
        ('crtend', '.section .ctors,"aw",@progbits\n.quad 0\n.section .dtors,"aw",@progbits\n.quad 0\n'),
    ]:
        path = root/(label+'.s')
        path.write_text(text)
        run(['gcc','-c',path,'-o',root/(label+'.o')])
    for label, body, expected in [
        ('legacy', '*(.ctors.* .ctors)', [-1,65535,300,200,101,0]),
        ('legacy-groups', '*(.ctors.65335) *(.ctors.65434) *(.ctors.65235) *(.ctors)', [200,101,300,65535,-1,0]),
    ]:
        path = root/(label+'.ld')
        path.write_text('OVERWRITE_SECTIONS { .ctors : { '+body+' } .dtors : { '+body.replace('.ctors','.dtors')+' } }\n')
        for linker in ['lld','bald']:
            out = root/(label+'-'+linker)
            run([root/linker/'ld.lld',root/'lists.o',root/'crtbegin.o',root/'crtend.o','-T',path,'-o',out])
            for section in ['.ctors','.dtors']:
                run(['objcopy','--dump-section='+section+'='+str(root/'words'),out])
                data = (root/'words').read_bytes()
                words = [int.from_bytes(data[i:i+8],'little',signed=True) for i in range(0,len(data),8)]
                print(label, linker, section, words, flush=True)
                if words != expected:
                    assert linker == 'bald' and a.allow_known_bugs, (label, linker, section, words, expected)
                    mismatches.append((label+section, words, expected))
print('All reference expectations verified; no skips. Candidate mismatches:', len(mismatches))
assert not mismatches or a.allow_known_bugs
