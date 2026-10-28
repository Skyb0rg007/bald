#!/usr/bin/env python3
"""Matched instruction counts and independent facts for round-two Mach-O repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from correctness_completion_support import macho
from bench_env import controlled_environment


def run(args, cwd, env, **kwargs):
    result = subprocess.run(list(map(str, args)), cwd=cwd, env=env, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(' '.join(map(str,args))+'\n'+result.stderr.decode(errors='replace'))
    return result


def facts(path, case):
    image = macho(path)
    syms = image['symbols']
    if case == 'ordinary':
        assert all('_f'+str(i) in syms for i in range(256))
        payload = image['sections'][('__DATA','__data')][3]
        assert payload[:8] == bytes.fromhex('8877665544332211')
        return {'functions':256,'payload':payload[:8].hex()}
    if case == 'dead_strip':
        assert '_main' in syms and '_kept' in syms and '_dead' not in syms
        return {'kept':['main','kept'],'dead_absent':True}
    if case == 'icf':
        assert syms['_f'][3] == syms['_g'][3]
        return {'folded':True}
    section = image['sections'][('__DATA_CONST','__cfstring')]
    assert section[1] in (32,64)
    return {'cfstring_bytes':section[1]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline',type=Path)
    parser.add_argument('candidate',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--samples',type=int,default=5)
    parser.add_argument('--cpu',type=int,default=min(os.sched_getaffinity(0)))
    parser.add_argument('--counter',choices=['perf','callgrind'],default='perf')
    options=parser.parse_args()
    root=options.output.resolve();root.mkdir(parents=True,exist_ok=True)
    os.sched_setaffinity(0,{options.cpu})
    env=controlled_environment();env['BALD_CACHE']='off'
    binaries={name:path.resolve() for name,path in [('baseline',options.baseline),('candidate',options.candidate)]}
    drivers={}
    for name,binary in binaries.items():
        folder=root/name;folder.mkdir(exist_ok=True)
        driver=folder/'ld64.lld'
        if driver.is_symlink():driver.unlink()
        driver.symlink_to(binary);drivers[name]=driver
    report={'counter':options.counter,'cpu':options.cpu,'environment':{k:env.get(k) for k in ['BALD_CACHE','LD_PRELOAD','MALLOC_CONF','LANG','LC_ALL','TZ']},'artifacts':{name:{'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()} for name,path in binaries.items()},'rows':[]}
    for arch in ['arm64','x86_64']:
        folder=root/arch;folder.mkdir(exist_ok=True)
        call='bl' if arch=='arm64' else 'callq'
        for case in ['ordinary','dead_strip','icf','cfstrings']:
            flags=['--no-fork','--threads=1','-arch',arch,'-platform_version','macos','13','13','-no_uuid']
            if case=='cfstrings':
                source=folder/'a.m';source.write_text('const void *a(void){return @"hello";}')
                other=folder/'b.m';other.write_text('const void *b(void){return @"hello";}')
                sources=[source,other];flags+=['-dylib','-install_name','/perf','-undefined','dynamic_lookup']
            else:
                source=folder/(case+'.s')
                if case=='ordinary':
                    text='.text\n'+''.join(f'.globl _f{i}\n_f{i}: ret\n' for i in range(256))+'.data\n.globl _payload\n_payload: .quad 0x1122334455667788\n'
                    flags+=['-dylib','-install_name','/perf']
                elif case=='dead_strip':
                    text=f'.text\n.globl _main,_kept,_dead\n_main: {call} _kept\nret\n_kept: nop\nret\n_dead: nop\nnop\nret\n'
                    flags+=['-static','-e','_main','-dead_strip']
                else:
                    text='.text\n.globl _f,_g\n_f: ret\n_g: ret\n'
                    flags+=['-dylib','-install_name','/perf','--icf=all']
                source.write_text(text+'.subsections_via_symbols\n');sources=[source]
            objects=[]
            for source in sources:
                obj=source.with_suffix('.o');objects.append(obj)
                run(['clang','--target='+arch+'-apple-macos13','-O1','-c',source,'-o',obj],root,env)
            row={'arch':arch,'case':case,'measurements':{},'facts':{}}
            for name,driver in drivers.items():
                output=folder/(case+'-'+name)
                command=[driver,*flags,*objects,'-o',output]
                run(command,root,env);row['facts'][name]=facts(output,case)
                if case=='cfstrings' and name=='candidate':assert row['facts'][name]['cfstring_bytes']==32
                values=[]
                for sample in range(options.samples):
                    log=folder/(case+'-'+name+'-'+str(sample)+'.'+options.counter)
                    if options.counter=='perf':
                        result=run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',*command],root,env)
                        match=re.search(r'^([0-9]+);[^\n]*instructions:u',log.read_text(),re.M)
                    else:
                        run(['valgrind','--tool=callgrind','--callgrind-out-file='+str(log),*command],root,env)
                        match=re.search(r'^summary: (\d+)',log.read_text(),re.M)
                    if not match:raise RuntimeError('Missing instruction count: '+str(log))
                    values.append(int(match[1]));facts(output,case)
                row['measurements'][name]={'samples':values,'median':statistics.median(values),'command':list(map(str,command))}
            if case!='cfstrings':assert row['facts']['baseline']==row['facts']['candidate']
            row['percent_change']=(row['measurements']['candidate']['median']/row['measurements']['baseline']['median']-1)*100
            report['rows'].append(row);(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
            print(arch,case,f"{row['percent_change']:+.3f}%",flush=True)
    print(root/'report.json')

if __name__=='__main__':main()
