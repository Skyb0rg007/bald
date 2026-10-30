#!/usr/bin/env python3
"""Native regression checks for F1553--F1559. Pass the candidate Bald binary."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

bald = Path(sys.argv[1]).resolve()
env = dict(os.environ, BALD_CACHE='off', RAYON_NUM_THREADS='1')
def run(*args):
    p = subprocess.run([str(a) for a in args], capture_output=True, env=env)
    assert p.returncode == 0, (args, p.stderr.decode(errors='replace'))
    return p.stdout
def assembly(name, text):
    Path(name+'.s').write_text(text)
    run('as', name+'.s', '-o', name+'.o')
    return name+'.o'
def section(path, name):
    Path('section.bin').unlink(missing_ok=True)
    run('objcopy', '--dump-section', name+'=section.bin', path)
    return Path('section.bin').read_bytes()
def link(program, *flags):
    return run(program, *flags, '-o', 'image')
with tempfile.TemporaryDirectory(prefix='bald-f1553-') as temp:
    os.chdir(temp)
    os.symlink(bald, 'ld.lld')
    lld = Path(temp)/'ld.lld'
    assembly('lib', '.globl dfun,dvar\n.type dfun,@function\ndfun: ret\n.data\n.type dvar,@object\ndvar: .long 1\n.size dvar,4\n')
    run('ld', '-shared', 'lib.o', '-o', 'libd.so')
    assembly('u', '.globl _start\n_start: mov $dfun,%eax\n mov dvar(%rip),%eax\n ret\n.section .debug_info,""\n.quad dfun,dvar\n.section .debug_ranges,""\n.quad dfun,dvar\n.section .meta,""\n.quad dfun,dvar\n')
    link(lld, 'u.o', 'libd.so')
    assert section('image','.debug_info') == section('image','.meta')
    assert section('image','.debug_ranges') == section('image','.meta')
    assert all(struct.unpack('<QQ', section('image','.meta')))
    assembly('piecopy', '.globl _start\n_start: mov dvar(%rip),%eax\n ret\n.section .debug_info,""\n.quad dvar\n.section .meta,""\n.quad dvar\n')
    link(lld, '-pie', 'piecopy.o', 'libd.so')
    assert section('image','.debug_info') == section('image','.meta')
    assert struct.unpack('<Q',section('image','.meta'))[0] != 0
    assembly('zero', '.globl _start\n_start: mov dvar(%rip),%eax; ret\n.section .debug_ranges,""\n.quad dvar\n.section .meta,""\n.quad dvar\n')
    Path('zero.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .dynamic : { *(.dynamic) } .bss 0 : { *(.bss) } }')
    link(lld, 'zero.o', 'libd.so', '-T', 'zero.ld')
    assert section('image','.meta') == bytes(8)
    assert section('image','.debug_ranges') == bytes(8)
    assembly('plain', '.globl _start\n_start: call dfun@PLT\n ret\n.section .debug_info,""\n.quad dfun\n')
    link(lld, 'plain.o', 'libd.so')
    assert section('image','.debug_info') == bytes(8)
    print('F1553: canonical PLT, executable/PIE copy, and plain import checks passed', flush=True)
    assembly('sy', '.globl _start\n_start: nop\n.dotsym: nop\n.data\n.globl d1\nd1: .long 1\n.section .tdata,"awT"\ntv: .long 1\n')
    Path('at.ld').write_text('SECTIONS { . = 0x8000000; .text : { *(.text) } .data 0x20000000 : AT(ADDR(.text)+SIZEOF(.text)) { *(.data) } .tdata : { *(.tdata) } }')
    tables = []
    for program in ['ld', bald]:
        link(program, 'sy.o', '-T', 'at.ld', '--oformat', 'symbolsrec')
        text = Path('image').read_text()
        tables.append(dict(line.split() for line in text.splitlines() if line.startswith('  ')))
    assert tables[0] == tables[1], tables
    print('F1554: symbolsrec LMA/TLS/name checks passed', flush=True)
    Path('raw.c').write_text('static const char m[]="hi"; const char *p=m; void _start(void){for(;;);}')
    run('gcc', '-O1', '-ffreestanding', '-c', 'raw.c', '-o', 'raw.o')
    for fmt in ['binary', 'ihex', 'srec', 'symbolsrec']:
        for flags in [[], ['-pie','--dynamic-linker=/loader'], ['-pie','--no-dynamic-linker'], ['-shared'], ['-static','-pie']]:
            outputs = []
            for program in ['ld', bald]:
                link(program, 'raw.o', '--eh-frame-hdr', '--oformat', fmt, *flags)
                data = Path('image').read_bytes()
                if fmt != 'binary':
                    records = [line for line in data.splitlines() if line.startswith((b'S',b':'))]
                    Path('records').write_bytes(b'\n'.join(records)+b'\n')
                    run('objcopy','-I','ihex' if fmt == 'ihex' else 'srec','-O','binary','records','decoded')
                    # Compare loaded bytes: explicit zero records and zero-filled gaps are equivalent.
                    headers = run('objdump','-h','-b','ihex' if fmt == 'ihex' else 'srec','records').decode()
                    origins = [int(fields[3],16) for line in headers.splitlines()
                               if (fields := line.split()) and fields[0].isdigit() and len(fields) >= 7]
                    data = (min(origins), Path('decoded').read_bytes())
                outputs.append(data)
            assert outputs[0] == outputs[1], (fmt, flags, len(outputs[0]),len(outputs[1]))
    print('F1555: all raw format and dynamic-mode combinations passed', flush=True)
    assembly('sg', '.stabs "sg.s",100,0,0,.Ltext0\n.text\n.Ltext0:\n.section .text.a,"ax"\n.globl _start\n_start: ret\n.stabs "_start:F1",36,0,0,_start\n.section .text.d,"ax"\n.globl dead\ndead: ret\n.stabs "dead:F1",36,0,0,dead\n.stabn 68,0,7,0\n.stabs "",36,0,0,1\n')
    # A surviving function after the removed block checks relocation remapping.
    with Path('sg.s').open('a') as source:
        source.write('.section .text.live,"ax"\n.globl live\nlive: ret\n.stabs "live:F1",36,0,0,live\n.stabs "",36,0,0,1\n')
    run('as','sg.s','-o','sg.o')
    results=[]
    for program in ['ld', bald]:
        link(program, '--gc-sections', '--undefined=live', 'sg.o')
        results.append(section('image','.stab'))
        live = int(next(line.split()[0] for line in run('nm','image').decode().splitlines() if line.endswith(' live')),16)
        assert struct.unpack_from('<I',results[-1],len(results[-1])-16)[0] == live
    # Code layout differs: compare header and record types, plus retained count.
    assert len(results[0]) == len(results[1]), [len(r) for r in results]
    assert results[0][:12] == results[1][:12]
    assert results[0][4::12] == results[1][4::12]
    print('F1556: stabs deletion, header count, and surviving relocation checks passed', flush=True)
    for program in [bald]:
        link(program, '-shared', 'lib.o', '--audit=a:b:a', '--audit=b:c', '-Pa:b', '--depaudit=c:a')
        tags=run('readelf','-dW','image').decode()
        assert tags.count('[a:b:c]') == 2, tags

    print('F1558: audit tags deduplicate names', flush=True)
    assembly('patch', '.globl _start\n_start: movb $0x90,patch(%rip)\n mov $60,%eax\n xor %edi,%edi\n syscall\npatch: nop\n')
    for flags in [['-N','-n'], ['-n','-N'], ['-N','-n','--no-nmagic']]:
        link(lld, 'patch.o', *flags)
        run(Path(temp)/'image')
    assembly('retain', '.globl _start,keep,drop\n_start: ret\nkeep: ret\ndrop: ret\n.section .debug_info,""\n.long 123\n')
    Path('keep.list').write_text('keep\n')
    for strip in ['-s','-S']:
        for flags in [[strip, '--retain-symbols-file=keep.list'], ['--retain-symbols-file=keep.list',strip]]:
            results=[]
            for program in ['ld', bald]:
                link(program,'retain.o',*flags)
                headers=run('readelf','-SW','image')
                symbols=run('readelf','-sW','image')
                results.append((b'.debug_info' in headers,
                                [name in symbols for name in [b' keep',b' drop',b' _start']]))
            assert results[0] == results[1], (flags,results)
    print('F1553--F1559 differential and runtime checks passed')

