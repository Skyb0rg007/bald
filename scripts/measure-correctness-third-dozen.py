#!/usr/bin/env python3
"""Bounded three-pair instruction controls for F1636-F1647."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--baseline',type=Path,required=True)
p.add_argument('--candidate',type=Path,required=True)
p.add_argument('--work',type=Path,required=True)
p.add_argument('--cases')
p.add_argument('--resume',action='store_true')
a=p.parse_args();work=a.work.resolve();work.mkdir(parents=True,exist_ok=a.resume)
env=dict(os.environ,VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind',BALD_CACHE='off',RAYON_NUM_THREADS='1')

def run(args,**kwargs):
    return subprocess.run(list(map(str,args)),cwd=work,env=env,check=True,capture_output=True,timeout=180,**kwargs)

def edited_value(path):
    import struct
    data=path.read_bytes();peoff=struct.unpack_from('<I',data,60)[0]
    start=peoff+24+struct.unpack_from('<H',data,peoff+20)[0]
    for i in range(struct.unpack_from('<H',data,peoff+6)[0]):
        at=start+40*i
        if data[at:at+8].rstrip(b'\0')==b'.data':
            offset=struct.unpack_from('<I',data,at+20)[0]
            return struct.unpack_from('<Q',data,offset)[0]
    raise AssertionError('missing output edit data')

def assembly(name,text,triple):
    source=work/(name+'.s');obj=source.with_suffix('.o');source.write_text(text)
    run(['clang','-target',triple,'-c',source,'-o',obj]);return obj

pe=assembly('pe','.text\n.globl mainCRTStartup\n.def mainCRTStartup; .scl 2; .type 32; .endef\nmainCRTStartup: ret\n'+''.join(f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n' for i in range(1000))+'.data\n'+''.join(f'.quad f{i}\n' for i in range(1000)), 'x86_64-windows-gnu')
small=assembly('small','.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n','x86_64-windows-gnu')
large=assembly('large','.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.space 4194304\n','x86_64-windows-gnu')
elf=assembly('elf','.text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n'+''.join(f'.section .data.x{i},"aw"\n.quad _start\n' for i in range(1000)), 'x86_64-linux-gnu')
rv=assembly('rv','.text\n.globl _start\n_start: ret\n.section .sdata,"aw"\n.word 1\n','riscv64-linux-gnu')
edit=assembly('edit','.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad 0\n','x86_64-windows-gnu')
import struct
edit_bytes=bytearray(edit.read_bytes())
for index in range(struct.unpack_from('<H',edit_bytes,2)[0]):
    at=20+40*index
    if edit_bytes[at:at+8].rstrip(b'\0')==b'.data':
        edit_offset=struct.unpack_from('<I',edit_bytes,at+20)[0]
        break
else: raise AssertionError('missing edit data')
cases=[('pe-gnu-edit','x86_64-w64-mingw32-ld',[edit]),('elf-gnu','ld',[elf]),('elf-lld','ld.lld',[elf]),('rv-gnu','ld',[rv]),('rv-lld','ld.lld',[rv]),('pe-lld-dense','lld-link',['/entry:mainCRTStartup','/subsystem:console',pe]),('pe-gnu-small','x86_64-w64-mingw32-ld',[small]),('pe-gnu-dense','x86_64-w64-mingw32-ld',[pe]),('pe-gnu-large','x86_64-w64-mingw32-ld',[large]),('pe-gnu-large-checksum-work','x86_64-w64-mingw32-ld',['--subsystem','native','-e','mainCRTStartup',large]),('pe-gnu-implib','x86_64-w64-mingw32-ld',['--shared','--export-all-symbols',pe])]
bins={}
for arm,binary in [('baseline',a.baseline),('candidate',a.candidate)]:
    directory=work/arm;directory.mkdir(exist_ok=a.resume);bins[arm]={}
    for flavor in ['ld','ld.lld','lld-link','x86_64-w64-mingw32-ld']:
        path=directory/flavor
        if path.is_symlink(): assert path.resolve()==binary.resolve()
        else: path.symlink_to(binary.resolve())
        bins[arm][flavor]=path
report={'baseline_sha256':hashlib.sha256(a.baseline.read_bytes()).hexdigest(),'candidate_sha256':hashlib.sha256(a.candidate.read_bytes()).hexdigest(),'pairs':3,'threshold_percent':1,'metric':'Callgrind Ir; no wall-time equivalence claim','environment':{'RAYON_NUM_THREADS':'1','BALD_CACHE':'off or per-arm retained path'},'policy':'Explicit global and CLI single-worker limits in both arms; prior CLI-only results retained','cases':[]}
if a.resume:
    old=json.loads((work/'summary.json').read_text())
    for field in ['baseline_sha256','candidate_sha256','pairs','threshold_percent','environment','policy']:
        assert old[field]==report[field],field
    report=old;report['resumed_after_environment_restart']=True
completed={(cell['name'],cell['retained']) for cell in report['cases']}
for name,flavor,flags in cases:
    if a.cases and name not in a.cases.split(','): continue
    for retained in ([True] if name=='pe-gnu-edit' else [False,True] if name in ['elf-lld','pe-lld-dense','pe-gnu-dense'] else [False]):
        if (name,retained) in completed: continue
        cell={'name':name,'retained':retained,'role':'new-required-work-diagnostic' if name=='pe-gnu-large' else 'regression-control','instructions':{arm:[] for arm in bins}}
        commands={}
        for arm in bins:
            output=work/arm/(name+'.out')
            extra=[]
            if retained: extra+=['--incremental']
            if name=='pe-gnu-implib':extra+=['--out-implib',str(work/arm/'exports.a')]
            commands[arm]=[bins[arm][flavor],'--no-fork','--threads=1',*extra,*flags,*(['/out:'+str(output)] if flavor=='lld-link' else ['-o',output])]
            env['BALD_CACHE']=str(output)+'.cache' if retained else 'off'
            run(commands[arm])
        for pair in range(3):
            if name=='pe-gnu-edit':
                struct.pack_into('<Q',edit_bytes,edit_offset,pair+1);edit.write_bytes(edit_bytes)
            for arm in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
                env['BALD_CACHE']=str(work/arm/(name+'.out'))+'.cache' if retained else 'off'
                profile=work/f'{name}-{retained}-{pair}-{arm}.callgrind'
                run(['/workspace/tooling/valgrind/usr/bin/valgrind','--tool=callgrind','--quiet','--callgrind-out-file='+str(profile),*commands[arm]])
                count=int(next(line.split()[1] for line in profile.read_text().splitlines() if line.startswith('summary:')))
                assert count>0;cell['instructions'][arm].append(count)
                if name=='pe-gnu-edit': assert edited_value(work/arm/(name+'.out'))==pair+1
        outputs=[bytearray((work/arm/(name+'.out')).read_bytes()) for arm in bins]
        # GNU's repaired checksum is the only expected difference in controls.
        if flavor=='x86_64-w64-mingw32-ld':
            import struct
            for data in outputs:
                peoff=struct.unpack_from('<I',data,60)[0];data[peoff+88:peoff+92]=bytes(4)
        assert outputs[0]==outputs[1],name
        if name=='pe-gnu-implib': assert (work/'baseline'/'exports.a').read_bytes()==(work/'candidate'/'exports.a').read_bytes()
        cell['instruction_delta_percent']=100*(statistics.median(cell['instructions']['candidate'])/statistics.median(cell['instructions']['baseline'])-1)
        cell['pass']=cell['instruction_delta_percent']<1
        report['cases'].append(cell);(work/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
        print(name,retained,cell['instruction_delta_percent'],flush=True)
if not a.cases: assert len(report['cases'])==14
report['pass']=all(c['pass'] for c in report['cases'] if c['role']=='regression-control');(work/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
