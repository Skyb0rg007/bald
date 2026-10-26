#!/usr/bin/env python3
"""Record bounded F316 default/no-AT/absent/custom-AT static and PIE controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('binary',type=Path)
p.add_argument('--baseline',type=Path,required=True)
p.add_argument('--evidence',type=Path,required=True)
a=p.parse_args()
rows=[]

def run(cmd,cwd):
    cmd=list(map(str,cmd))
    if Path(cmd[0]).name in ['candidate-ld','baseline-ld']:
        cmd[1:1]=['--no-fork','--threads=1']
    r=subprocess.run(list(map(str,cmd)),cwd=cwd,capture_output=True,timeout=60,env=dict(os.environ,BALD_CACHE='off'))
    return dict(argv=list(map(str,cmd)),status=r.returncode,stderr=r.stderr.decode(errors='backslashreplace'))

def metadata(path):
    b=path.read_bytes()
    phoff,shoff=struct.unpack_from('<QQ',b,32)
    phsize,phnum,shsize,shnum,strings=struct.unpack_from('<HHHHH',b,54)
    ph=[list(struct.unpack_from('<IIQQQQQQ',b,phoff+i*phsize)) for i in range(phnum)]
    sh=[struct.unpack_from('<IIQQQQIIQQ',b,shoff+i*shsize) for i in range(shnum)]
    st=sh[strings]; names=b[st[4]:st[4]+st[5]]
    sections={}
    for s in sh:
        name=names[s[0]:].split(b'\0',1)[0]
        if name in [b'.text',b'.data',b'.extra',b'.interp',b'.dynsym',b'.dynamic',b'.data.rel.ro']:
            loads=[h for h in ph if h[0]==1 and h[3]<=s[3]<h[3]+h[6]]
            sections[name.decode()]=dict(vma=s[3],size=s[5],lma=loads[0][4]+s[3]-loads[0][3] if loads else None)
    return dict(entry=struct.unpack_from('<Q',b,24)[0],phdrs=ph,sections=sections,
                relro=[h for h in ph if h[0]==0x6474e552],sha256=hashlib.sha256(b).hexdigest())

with tempfile.TemporaryDirectory(prefix='positional-controls-') as td:
    w=Path(td)
    (w/'candidate-ld').symlink_to(a.binary.resolve())
    (w/'baseline-ld').symlink_to(a.baseline.resolve())
    (w/'e.s').write_text('.globl _start\n.text\n_start: mov payload(%rip),%edi; mov $60,%eax; syscall\n.data\npayload: .long 7\n.section .unusual,"ax"\nextra: ret\n.section .data.rel.ro,"aw"\n.quad _start\n')
    assert run(['as','e.s','-o','e.o'],w)['status']==0
    scripts={
        'no-AT':'SECTIONS { .extra : { *(.unusual) } }',
        'absent':'SECTIONS { .absent 0x700000 : { *(.absent) } }',
        'custom-AT':'SECTIONS { .extra : AT(0x800000) { *(.unusual) } }',
        'MEMORY':'MEMORY { run (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 rom : ORIGIN = 0x800000, LENGTH = 0x20000 } SECTIONS { .text : { *(.text) } >run AT>rom .data : { *(.data) } >run AT>rom }',
    }
    for pie in [False,True]:
        flags=['-pie','--no-dynamic-linker'] if pie else []
        for kind,norelro in [('no-AT',False),('absent',False),('custom-AT',False),('custom-AT',True),('MEMORY',False)]:
            script=scripts[kind]
            case_flags=flags+(['-z','norelro'] if norelro else [])
            (w/'s.ld').write_text(script)
            row=dict(kind=kind,pie=pie,norelro=norelro,script=script)
            for who,tool in [('reference',Path('/usr/bin/ld')),('baseline',w/'baseline-ld'),('candidate',w/'candidate-ld')]:
                output=w/who;output.unlink(missing_ok=True)
                r=run([tool,*case_flags,'-e','_start','e.o','s.ld','-o',output],w)
                if r['status']==0:
                    r['metadata']=metadata(output)
                    try:r['native']=run([output],w)['status']
                    except OSError as e:r['native_error']=str(e)
                row[who]=r
            rows.append(row)
            a.evidence.write_text(json.dumps(dict(rows=rows),indent=2)+'\n')
            assert (row['reference']['status']==0)==(row['candidate']['status']==0),row
            if row['candidate']['status']==0:
                assert row['candidate'].get('native')==row['reference'].get('native')==7,row
                if kind=='custom-AT':
                    assert row['candidate']['metadata']['sections']['.extra']['lma']==0x800000,row
                    assert bool(row['candidate']['metadata']['relro'])==bool(row['reference']['metadata']['relro'])== (not norelro),row
                if kind=='no-AT':
                    row['preserves_baseline_bytes']=row['candidate']['metadata']['sha256']==row['baseline']['metadata']['sha256']
                    assert row['preserves_baseline_bytes'],row
a.evidence.write_text(json.dumps(dict(rows=rows),indent=2)+'\n')
print(f'{len(rows)} bounded positional controls passed; exact headers/RELRO retained without normalization')
