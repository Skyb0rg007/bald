#!/usr/bin/env python3
"""Paired instruction controls for oldest50 script typing and GNU PLT unwind work.

Identical-input controls, manually resolved aliases, and newly enabled PLT CFI
are reported separately; the latter two never claim identical frozen inputs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import runpy
import shutil
import statistics
import subprocess
import sys
from correctness_elf_support import Elf
from reference_lld import reference_lld


def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def run(command,root,env):
    result=subprocess.run(list(map(str,command)),cwd=root,env=env,capture_output=True,timeout=90)
    assert result.returncode==0,(command,result.stderr.decode(errors='replace'))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline',required=True,type=Path);parser.add_argument('--candidate',required=True,type=Path)
    parser.add_argument('--out',required=True,type=Path);parser.add_argument('--runs',type=int,default=15);parser.add_argument('--cpu',type=int,default=91)
    parser.add_argument('--baseline-has-plt-unwind',action='store_true');parser.add_argument('--baseline-has-typed-aliases',action='store_true');parser.add_argument('--case',action='append',default=[]);parser.add_argument('--warmups',type=int,default=3)
    args=parser.parse_args();os.sched_setaffinity(0,{args.cpu})
    binaries={'baseline':args.baseline.resolve(),'candidate':args.candidate.resolve()}
    saved=sys.argv;sys.argv=['plt-helpers',str(args.baseline)]
    helpers=runpy.run_path(str(Path(__file__).with_name('test-correctness-oldest50-plt-unwind.py')),run_name='plt_helpers');sys.argv=saved
    env=dict(os.environ,BALD_CACHE='off',DEBUGINFOD_URLS='')
    work=args.out.with_suffix('.work');work.mkdir(parents=True,exist_ok=False)
    rows=[];checks={};summary={};rng=random.Random(1072523)
    report={'cpu':args.cpu,'counter':'instructions:u','pairs':args.runs,'warmups':args.warmups,'validation_only':args.runs==0,'gate_percent':1.0,
            'binary_sha256':{arm:digest(binary)for arm,binary in binaries.items()},'work':str(work),'cases':checks,'rows':rows,'summary':summary,'baseline_capabilities':{'plt_unwind':args.baseline_has_plt_unwind,'typed_aliases':args.baseline_has_typed_aliases},'manual_alias_policy':'Matched conditional expression trees' if args.baseline_has_typed_aliases else 'Cost reported only: baseline uses a simpler, distinct expression tree',
            'environment':{key:value for key,value in env.items()if key.startswith(('BALD_','MIMALLOC_','DEBUGINFOD_'))}}
    cases=[(kind,count)for kind in ['conditional','segment-start','manual-typed-alias']for count in [128,1024]]+[('gnu-plt-unwind',count)for count in [256,1024]]
    for kind,count in cases:
        label=f'{kind}-{count}'
        if args.case and label not in args.case:continue
        root=work/label;root.mkdir()
        scripts={};flavor='ld'if kind=='gnu-plt-unwind'else'ld.lld'
        if kind=='gnu-plt-unwind':
            source='.text\n.globl _start\n_start:\n.cfi_startproc\n'+''.join(f'call imported{i}@PLT\n'for i in range(count))+ 'mov $60,%eax\nmov $42,%edi\nsyscall\n.cfi_endproc\n.section .note.GNU-stack,"",@progbits\n'
            provider='.text\n'+''.join(f'.globl imported{i}\n.type imported{i},@function\nimported{i}: ret\n'for i in range(count))
            (root/'provider.s').write_text(provider);run(['clang','-c','provider.s','-o','provider.o'],root,env)
            run(['ld','-shared','-soname','libprovider.so','provider.o','-o','libprovider.so'],root,env)
            flags=['--eh-frame-hdr','-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath','$ORIGIN','input.o','libprovider.so']
            comparison=('identical-input-and-output' if args.baseline_has_plt_unwind else 'newly-enabled-feature: baseline lacks GNU PLT CFIs; outputs intentionally differ')
        else:
            source='.text\n.globl _start,fn,other\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\nfn: ret\nother: ret\n'
            if kind=='manual-typed-alias':source += '.type fn,@function\n.type other,@object\n'
            header='ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } .data 0x500000 : { *(.data) } }\n'
            for arm in binaries:
                expression='fn'if kind=='manual-typed-alias'and arm=='baseline'and not args.baseline_has_typed_aliases else'SEGMENT_START("text-segment",fn)'if kind=='segment-start'else'_start > 0 ? fn : other'
                scripts[arm]=header+''.join(f'selected{i} = {expression};\n'for i in range(count))
            flags=['input.o','-T','layout.ld'];comparison='manual-equivalent-alias: distinct scripts, equal behavior and output'if kind=='manual-typed-alias'and not args.baseline_has_typed_aliases else'identical-input-and-output'
        (root/'input.s').write_text(source);run(['clang','-c','input.s','-o','input.o'],root,env)
        state={};reference_checks={}
        for arm,binary in binaries.items():
            directory=root/arm;directory.mkdir();(directory/flavor).symlink_to(binary)
            shutil.copy2(root/'input.o',directory/'input.o')
            if kind=='gnu-plt-unwind':shutil.copy2(root/'libprovider.so',directory/'libprovider.so')
            else:(directory/'layout.ld').write_text(scripts[arm])
            command=['./'+flavor,'--no-fork','--threads=1',*flags,'-o','out']
            result=run(command,directory,env);image=Elf(directory/'out')
            assert subprocess.run([directory/'out'],env=env,timeout=10).returncode==42
            cold=digest(directory/'out')
            reference=run(['ld'if flavor=='ld'else reference_lld('ld.lld'),*flags,'-o','reference'],directory,env)
            oracle=Elf(directory/'reference')
            if kind=='gnu-plt-unwind':
                actual=helpers['PltUnwind'].plt_frames(None,image);expected=helpers['PltUnwind'].plt_frames(None,oracle)
                assert expected and all(covered for _,_,covered in expected)
                assert all(bool(covered)==(arm=='candidate' or args.baseline_has_plt_unwind)for _,_,covered in actual)
                if arm=='candidate' or args.baseline_has_plt_unwind:
                    for name,row,covered in actual:
                        frame=covered[0]
                        for delta in [0,5,6,15,16,26,27,row[5]-1]:assert helpers['cfa'](frame,row[3]+delta,64)==8*helpers['actual_stack_words'](image,name,row,delta)
                reference_checks[arm]={'reference_plt_regions':len(expected),'output_plt_regions':len(actual),'output_covered_regions':sum(bool(x[2])for x in actual),'reference_covered_regions':sum(bool(x[2])for x in expected)}
            else:
                names=[f'selected{i}'for i in range(count)]
                assert {name:image.symbols()[name]for name in names}=={name:oracle.symbols()[name]for name in names}
                reference_checks[arm]={'selected_symbols':count,'metadata_equal_to_pinned_lld':True}
            cache_env=dict(env,BALD_CACHE=str(directory/'cache'))
            warm=command+['--incremental','--stats'];run(warm,directory,cache_env);null=run(warm,directory,cache_env)
            assert b'null-link:'in null.stderr,null.stderr
            state[arm]={'directory':directory,'command':command,'warm':warm,'cache_env':cache_env,'cold_sha256':cold,'null_sha256':digest(directory/'out')}
        if kind!='gnu-plt-unwind' or args.baseline_has_plt_unwind:
            assert state['baseline']['cold_sha256']==state['candidate']['cold_sha256'],(label,'cold outputs differ')
            assert state['baseline']['null_sha256']==state['candidate']['null_sha256'],(label,'null outputs differ')
        checks[label]={'kind':comparison,'input_sha256':digest(root/'input.o'),'scripts':scripts,'script_sha256':{arm:hashlib.sha256(text.encode()).hexdigest()for arm,text in scripts.items()},'reference':reference_checks,
                       'cold_sha256':{arm:item['cold_sha256']for arm,item in state.items()},'null_sha256':{arm:item['null_sha256']for arm,item in state.items()},'runtime_exit':42}
        for phase in ['cold','null']:
            if phase=='null':
                # Cold samples replace the retained image; restore its proof before
                # counting the three actual null-route warmups.
                for item in state.values():run(item['warm'],item['directory'],item['cache_env'])
            for _ in range(args.warmups):
                for arm,item in state.items():
                    command=item['command']if phase=='cold'else item['warm']
                    active_env=env if phase=='cold'else item['cache_env']
                    warmed=run(command,item['directory'],active_env)
                    assert digest(item['directory']/'out')==item[phase+'_sha256']
                    if phase=='null':assert b'null-link:'in warmed.stderr,warmed.stderr
            for pair in range(args.runs):
                order=list(binaries);rng.shuffle(order)
                for arm in order:
                    item=state[arm];directory=item['directory'];command=item['command']if phase=='cold'else item['warm'];active_env=env if phase=='cold'else item['cache_env']
                    result=run(['perf','stat','-x,','-e','instructions:u','-o','counters','--',*command],directory,active_env)
                    assert digest(directory/'out')==item[phase+'_sha256'],(label,phase,arm)
                    if phase=='null':assert b'null-link:'in result.stderr,result.stderr
                    counter=(directory/'counters').read_text();instructions=sum(int(line.split(',')[0])for line in counter.splitlines()if ',instructions:u,'in line)
                    assert instructions>0
                    rows.append({'case':label,'phase':phase,'pair':pair,'arm':arm,'instructions':instructions,'perf_raw':counter,'route':result.stderr.decode(errors='replace')if phase=='null'else None})
            if args.runs:
                medians={arm:statistics.median(row['instructions']for row in rows if row['case']==label and row['phase']==phase and row['arm']==arm)for arm in binaries}
                ratio=medians['candidate']/medians['baseline'];gate_applies=kind!='manual-typed-alias' or args.baseline_has_typed_aliases;summary[label+'/'+phase]={**medians,'ratio':ratio,'change_percent':100*(ratio-1),'gate_applies':gate_applies,'gate_pass':ratio<=1.01 if gate_applies else None,'kind':comparison}
                print(label,phase,f'{100*(ratio-1):+.4f}%',flush=True)
            args.out.write_text(json.dumps(report,indent=2)+'\n')
    assert all(cell['gate_pass']is not False for cell in summary.values()),summary

if __name__=='__main__':main()
