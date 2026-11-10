#!/usr/bin/env python3
"""Check executable page mappings after LLD INSERT alignment and real execution."""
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

def command(args):
    return subprocess.run([str(x) for x in args], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def ok(args):
    result = command(args)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout

def mapped_code(image):
    headers = ok(['readelf', '-lW', image])
    loads = []
    for line in headers.splitlines():
        f = line.split()
        if f and f[0] == 'LOAD':
            offset, addr, size, align = (int(f[1],16), int(f[2],16), int(f[5],16), int(f[-1],16))
            assert addr % align == offset % align, (image, line)
            loads.append((addr, size, ''.join(f[6:-1])))
    sections = ok(['readelf', '-SW', image])
    f = next(line.split() for line in sections.splitlines() if '.ins.text' in line.split())
    at = f.index('.ins.text')
    address, size = int(f[at+2],16), int(f[at+4],16)
    for page in range(address//4096, (address+size-1)//4096+1):
        permissions = None
        for addr, mem, flags in loads:
            if mem and addr//4096 <= page <= (addr+mem-1)//4096:
                permissions = flags
        if permissions is None or 'E' not in permissions:
            return False, loads
    return True, loads

with a.bald.open('rb') as f:
    print('Candidate:', a.bald.resolve(), 'sha256='+hashlib.file_digest(f,'sha256').hexdigest())
print('Reference:', ok([a.reference, '--version']).strip())
print('Compiler:', ok(['gcc', '--version']).splitlines()[0])
failures = []
with tempfile.TemporaryDirectory(prefix='round17-insert-mapping-') as tmp:
    root = Path(tmp)
    for side, target in [('lld',a.reference),('bald',a.bald)]:
        d = root/side
        d.mkdir()
        (d/'ld.lld').symlink_to(target.resolve())
    forms = {
        'body': 'SECTIONS { .ins.ro : { *(.ins.ro) . = ALIGN(32); } .ins.text : { *(.ins.text) } } INSERT AFTER .eh_frame;',
        'header': 'SECTIONS { .ins.ro ALIGN(64) : { *(.ins.ro) } .ins.text : { *(.ins.text) } } INSERT AFTER .eh_frame;',
    }
    cases = [(form,mode,'both') for form in forms for mode in ['-no-pie','-pie','-static']]
    cases += [('body','-no-pie',flag) for flag in ['default','noseparate','no-rosegment']]
    flags = {'both':['-Wl,-z,noseparate-code,--no-rosegment'], 'default':[], 'noseparate':['-Wl,-z,noseparate-code'], 'no-rosegment':['-Wl,--no-rosegment']}
    for form,mode,flag in cases:
        script = root/(form+'.ld')
        script.write_text(forms[form])
        for side in ['lld','bald']:
            image = root/(side+form+mode+flag)
            ok(['gcc','-O1','-w','-fuse-ld=lld','-B'+str(root/side)+'/',fixtures/'main.c',mode,'-Wl,-T,'+str(script),*flags[flag],'-o',image])
            result = command([image])
            mapped, loads = mapped_code(image)
            print(form,mode,flag,side,'exit='+str(result.returncode),'stdout='+repr(result.stdout),'executable='+str(mapped),flush=True)
            if result.returncode != 0 or result.stdout != '42 4\n' or not mapped:
                print(' LOADs:',loads,flush=True)
                assert side == 'bald' and a.allow_known_bugs
                failures.append((form,mode,flag))
    cross = {
        'aarch64': ('aarch64-linux-gnu', 'qemu-aarch64', '.text\n.globl _start\n_start: b ins_fn\n.section .rodata,"a"\n.word 7\n.section .x,"a"\n.word 1\n.section .ins.text,"ax"\nins_fn: mov x0,#42\nmov x8,#93\nsvc #0\n.data\n.quad 9\n'),
        'arm': ('armv7-linux-gnueabihf', 'qemu-arm', '.syntax unified\n.arm\n.text\n.globl _start\n_start: b ins_fn\n.section .rodata,"a"\n.word 7\n.section .x,"a"\n.word 1\n.section .ins.text,"ax"\nins_fn: mov r0,#42\nmov r7,#1\nsvc #0\n.data\n.word 9\n'),
        'riscv64': ('riscv64-linux-gnu', 'qemu-riscv64', '.option norelax\n.text\n.globl _start\n_start: j ins_fn\n.section .rodata,"a"\n.word 7\n.section .x,"a"\n.word 1\n.section .ins.text,"ax"\nins_fn: li a0,42\nli a7,93\necall\n.data\n.quad 9\n'),
    }
    script = root/'cross.ld'
    for arch,(triple,qemu,source) in cross.items():
        assembly = root/(arch+'.s')
        assembly.write_text(source)
        obj = root/(arch+'.o')
        ok(['llvm-mc','-filetype=obj','-triple='+triple,assembly,'-o',obj])
        for form,body in [('body','.x : { *(.x) . = ALIGN(32); }'),('header','.x ALIGN(64) : { *(.x) }')]:
            script.write_text('SECTIONS { '+body+' .ins.text : { *(.ins.text) } } INSERT AFTER .rodata;')
            for side in ['lld','bald']:
                image = root/(arch+'-'+form+'-'+side)
                ok([root/side/'ld.lld',obj,'-static','-z','noseparate-code','--no-rosegment','-z','max-page-size=4096','-T',script,'-o',image])
                result = command([qemu,image])
                mapped,loads = mapped_code(image)
                print('cross',arch,form,side,'exit='+str(result.returncode),'executable='+str(mapped),flush=True)
                if result.returncode != 42 or not mapped:
                    print(' LOADs:',loads,flush=True)
                    assert side == 'bald' and a.allow_known_bugs
                    failures.append((arch,form))
print('All reference expectations verified; no skips. Candidate mismatches:',len(failures))
assert not failures or a.allow_known_bugs
