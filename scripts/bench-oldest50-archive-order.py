#!/usr/bin/env python3
"""F531/F534 archive-heavy paired instruction controls, with actual route proofs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
from bench_env import controlled_environment
from reference_lld import reference_lld
from correctness_completion_support import elf
import struct


def checked(command, environment):
    result=subprocess.run(list(map(str,command)),env=environment,capture_output=True,timeout=90)
    if result.returncode:raise RuntimeError((command,result.returncode,result.stderr.decode(errors='replace')))
    return result


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline',type=Path,required=True)
    parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--cpu',type=int,required=True)
    parser.add_argument('--samples',type=int,default=15)
    parser.add_argument('--warmups',type=int,default=3)
    parser.add_argument('--members',type=int,default=128)
    args=parser.parse_args();os.sched_setaffinity(0,{args.cpu})
    root=args.work.resolve();root.mkdir(parents=True,exist_ok=True)
    environment=controlled_environment()
    plain=dict(environment,BALD_CACHE='off')
    def assemble(name,source):
        path=root/(name+'.s');path.write_text(source)
        output=path.with_suffix('.o');checked(['clang','-c',path,'-o',output],plain);return output
    start=assemble('start','.text\n.globl _start\n.weak shared\n_start:\n'+''.join(f'call f{i}\n' for i in range(args.members))+
                   'call shared\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    families={}
    for grouped in [False,True]:
        section='.section .text.shared,"axG",@progbits,shared,comdat' if grouped else '.text'
        regular=assemble('regular-'+str(grouped),section+'\n.weak shared\n.type shared,@function\nshared:mov $42,%eax\nret\n.section .note.GNU-stack,"",@progbits\n')
        objects=[]
        for i in range(args.members):
            objects.append(assemble(f'member-{grouped}-{i}',f'.text\n.globl f{i}\nf{i}:ret\n'+section+
                '\n.weak shared\n.type shared,@function\nshared:mov $21,%eax\nret\n'+
                '.data\n'+''.join(f'.globl value_{i}_{j}\nvalue_{i}_{j}:.quad {j}\n' for j in range(64))+
                '.section .note.GNU-stack,"",@progbits\n'))
        archive=root/('grouped.a' if grouped else 'weak.a');checked(['ar','rcs',archive,*objects],plain)
        families['comdat' if grouped else 'weak']=(archive,regular,objects)
    report={'limit':1.01,'members':args.members,'samples':args.samples,'warmups':args.warmups,
            'baseline':{'path':str(args.baseline.resolve()),'sha256':sha(args.baseline)},
            'candidate':{'path':str(args.candidate.resolve()),'sha256':sha(args.candidate)},
            'inputs':{p.name:sha(p) for p in root.iterdir() if p.suffix in ['.o','.a']},'cases':[]}
    for family,(archive,regular,objects) in families.items():
        for flavor in ['bald','ld.lld']:
            for shape,inputs,expected in [
                ('eager-first',[regular,start,archive],42),
                ('member-first',[start,archive,regular],21),
                ('no-eager-tie',[start,archive],21),
                ('late-member',['--start-group',archive,regular,start,'--end-group'],42),
                ('equivalent-explicit',[regular,start,*objects],42),
            ]:
                name=family+'-'+flavor+'-'+shape
                layout_flags=['--image-base=0x400000'] if flavor=='ld.lld' else ['-Ttext-segment=0x400000']
                oracle=root/(name+'-oracle')
                reference='ld' if flavor=='bald' else reference_lld('ld.lld')
                checked([reference,*layout_flags,*inputs,'-o',oracle],plain)
                status=subprocess.run([oracle],env=plain,timeout=10).returncode
                if status!=expected:raise RuntimeError(('reference runtime',name,status,expected))
                for route in ['cold','null']:
                    cell={'name':name+'-'+route,'route':route,'oracle_runtime':expected,'gate_applies':shape!='late-member','shared_image_base':0x400000,'rows':{'baseline':[],'candidate':[]}}
                    commands={};envs={};proof={}
                    for arm,binary in [('baseline',args.baseline),('candidate',args.candidate)]:
                        directory=root/(name+'-'+route+'-'+arm);directory.mkdir(exist_ok=True)
                        driver=directory/flavor;driver.unlink(missing_ok=True);driver.symlink_to(binary.resolve())
                        output=directory/'out'
                        commands[arm]=[driver,'--no-fork','--threads=1','--stats',*layout_flags,*(['--incremental'] if route=='null' else []),*inputs,'-o',output]
                        envs[arm]=dict(environment,BALD_CACHE=str(directory/'cache') if route=='null' else 'off')
                        checked(commands[arm],envs[arm])
                        actual=subprocess.run([output],env=plain,timeout=10).returncode
                        # Frozen e5 is known wrong on late extraction ties.
                        # Keep that defect explicit; never normalize its bytes.
                        allowed=21 if arm=='baseline' and shape=='late-member' else expected
                        if actual!=allowed:raise RuntimeError((name,arm,actual,allowed))
                        image=elf(output);records=image['sections']['.symtab'][1];names=image['sections']['.strtab'][1]
                        selected=set()
                        for at in range(0,len(records),24):
                            offset,info,other,index,value,size=struct.unpack_from('<IBBHQQ',records,at)
                            label=names[offset:].split(b'\0',1)[0]
                            if index and label.startswith(b'f') and label[1:].isdigit():selected.add(label.decode())
                        if selected!={f'f{i}' for i in range(args.members)}:raise RuntimeError(('selected member set mismatch',name,arm,selected))
                        proof[arm]={'runtime':actual,'sha256':sha(output),'expected_semantic_change':actual!=expected,'selected_members':len(selected)}
                    for sample in range(args.warmups+args.samples):
                        order=['baseline','candidate'] if sample%2==0 else ['candidate','baseline']
                        for arm in order:
                            directory=Path(commands[arm][-1]).parent;counter=directory/'perf.csv'
                            result=checked(['perf','stat','-x,','-e','instructions:u','-o',counter,'--',*commands[arm]],envs[arm])
                            stderr=result.stderr.decode(errors='replace')
                            if route=='null' and 'bald: null-link:' not in stderr:raise RuntimeError(('null route not proved',name,arm,stderr))
                            if route=='cold' and ('null-link:' in stderr or 'replace-write:' in stderr or '  extract:' not in stderr):raise RuntimeError(('full route not proved',name,arm,stderr))
                            counts=[line.split(',')[0] for line in counter.read_text().splitlines() if ',instructions:u,' in line]
                            if len(counts)!=1 or not counts[0].isdigit():raise RuntimeError('missing instruction counter')
                            if sha(Path(commands[arm][-1]))!=proof[arm]['sha256']:raise RuntimeError('unstable full/null output bytes')
                            if sample>=args.warmups:cell['rows'][arm].append({'instructions':int(counts[0]),'stderr':stderr})
                    for arm in commands:
                        cold=root/(name+'-'+arm+'-fresh')
                        checked([*commands[arm][:-1],cold],plain)
                        if cold.read_bytes()!=Path(commands[arm][-1]).read_bytes():raise RuntimeError(('fresh mismatch',name,arm,route))
                        proof[arm]['fresh_bytes_match']=True
                    if shape!='late-member' and proof['baseline']['sha256']!=proof['candidate']['sha256']:raise RuntimeError(('baseline/candidate output mismatch',name,route))
                    cell['proofs']=proof;cell['medians']={arm:statistics.median(row['instructions'] for row in rows) for arm,rows in cell['rows'].items()}
                    cell['candidate_over_baseline']=cell['medians']['candidate']/cell['medians']['baseline'];cell['pass']=cell['candidate_over_baseline']<=report['limit'] if cell['gate_applies'] else None;cell['performance_requirement']='equivalent-correct-output<=1.01' if cell['gate_applies'] else 'diagnostic: formerly wrong output now performs required work';report['cases'].append(cell)
                    (root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
                    print(cell['name'],cell['candidate_over_baseline'],flush=True)
    report['pass']=all(cell['pass'] for cell in report['cases'] if cell['gate_applies']);(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return 0 if report['pass'] else 1


if __name__=='__main__':raise SystemExit(main())
