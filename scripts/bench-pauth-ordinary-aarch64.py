#!/usr/bin/env python3
"""Paired ordinary AArch64 linker controls: 128 objects, GOT, TLS, calls and symbol classes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import time
from bench_env import controlled_environment
from correctness_completion_support import elf
from reference_lld import reference_lld


def checked(command, env, **kwargs):
    result=subprocess.run(list(map(str,command)),env=env,capture_output=True,timeout=90,**kwargs)
    if result.returncode:
        raise RuntimeError(f'{command}: rc={result.returncode}\n{result.stderr.decode(errors="replace")}')
    return result


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(root, env):
    corpus=root/'corpus';corpus.mkdir(exist_ok=True)
    objects=[]
    for i in range(128):
        visibility=['',f'.hidden data{i}\n',f'.protected data{i}\n'][i%3]
        ext=(f'adrp x4,:gottprel:ext_tls\nldr x4,[x4,:gottprel_lo12:ext_tls]\nldr x4,[x3,x4]\nadd x0,x0,x4\n' if i%2 else
             'str x0,[sp,#16]\nadrp x0,:tlsdesc:ext_tls\nldr x1,[x0,:tlsdesc_lo12:ext_tls]\nadd x0,x0,:tlsdesc_lo12:ext_tls\n.tlsdesccall ext_tls\nblr x1\nmrs x2,tpidr_el0\nldr x3,[x2,x0]\nldr x0,[sp,#16]\nadd x0,x0,x3\n')
        source=(f'.text\n.p2align 2\n.globl fn{i}\n.type fn{i},@function\nfn{i}:\nstp x29,x30,[sp,#-32]!\nmov x29,sp\nbl '+('ordinary_ifunc' if i==0 else 'provider')+'\n'
                f'adrp x1,:got:data{i}\nldr x1,[x1,:got_lo12:data{i}]\nldr x1,[x1]\nadd x0,x0,x1\n'
                f'adrp x2,:gottprel:tls{i}\nldr x2,[x2,:gottprel_lo12:tls{i}]\nmrs x3,tpidr_el0\nldr x5,[x3,x2]\nadd x0,x0,x5\n'+ext+
                f'ldp x29,x30,[sp],#32\nret\n.size fn{i},.-fn{i}\n.globl alias{i}\n.set alias{i},fn{i}\n'
                f'.weak weak{i}\n.type weak{i},@function\nweak{i}: ret\n.size weak{i},.-weak{i}\n'
                f'.data\n.p2align 3\n.globl data{i}\n'+visibility+f'.type data{i},@object\ndata{i}: .quad {i+1}\n.size data{i},8\n'
                f'.quad fn{i}\n.weak missing{i}\n.quad missing{i}\n.quad weak{i}\n'
                f'.section .tdata,"awT",@progbits\n.p2align 3\n.globl tls{i}\n.type tls{i},@tls_object\ntls{i}: .quad 2\n.size tls{i},8\n.comm common{i},8,8\n')
        if i==0:
            source+='.text\n.globl ordinary_ifunc\n.hidden ordinary_ifunc\n.type ordinary_ifunc,@gnu_indirect_function\nordinary_ifunc: adr x0,ordinary_impl\nret\nordinary_impl: mov x0,#3\nret\n'
        asm=corpus/f'object{i:03}.s';obj=asm.with_suffix('.o');objects.append(obj)
        if not asm.exists() or asm.read_text()!=source or not obj.exists():
            asm.write_text(source);checked(['clang','--target=aarch64-linux-gnu','-c',asm,'-o',obj],env)
    provider_source=corpus/'provider.s';provider_object=provider_source.with_suffix('.o');provider=corpus/'libprovider.so'
    text='.text\n.globl provider\n.type provider,@function\nprovider: mov x0,#3\nret\n.section .tdata,"awT",@progbits\n.p2align 3\n.globl ext_tls\n.type ext_tls,@tls_object\next_tls: .quad 4\n.size ext_tls,8\n'
    if not provider_source.exists() or provider_source.read_text()!=text or not provider_object.exists():
        provider_source.write_text(text);checked(['clang','--target=aarch64-linux-gnu','-c',provider_source,'-o',provider_object],env)
    checked([reference_lld('ld.lld'),'-shared','--build-id=none','-soname','libprovider.so',provider_object,'-o',provider],env)
    entry_source=corpus/'entry.s';entry=entry_source.with_suffix('.o')
    text='.text\n.globl _start\n.type _start,@function\n_start: mov x19,#0\n'+''.join(f'bl fn{i}\nadd x19,x19,x0\n' for i in range(128))+'sub sp,sp,#16\nstr x19,[sp]\nmov x0,#1\nmov x1,sp\nmov x2,#8\nmov x8,#64\nsvc #0\nmov x0,#0\nmov x8,#93\nsvc #0\n'
    if not entry_source.exists() or entry_source.read_text()!=text or not entry.exists():
        entry_source.write_text(text);checked(['clang','--target=aarch64-linux-gnu','-c',entry_source,'-o',entry],env)
    return corpus,objects,provider,entry


def symbols(image):
    sections=image['sections'];header,data=sections['.symtab']
    # The string table named by sh_link is obtained by its original section index.
    shoff=struct.unpack_from('<Q',image['data'],40)[0]
    strings_header=struct.unpack_from('<IIQQQQIIQQ',image['data'],shoff+64*header[6])
    strings=image['data'][strings_header[4]:strings_header[4]+strings_header[5]]
    result={}
    for at in range(0,len(data),24):
        name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',data,at)
        label=strings[name:].split(b'\0',1)[0].decode(errors='replace')
        result[label]=(info,other,section,value,size)
    return result


def facts(path):
    image=elf(path);syms=symbols(image)
    for i in range(128):
        assert syms[f'fn{i}'][0]&15==2 and syms[f'fn{i}'][2]>0
        assert syms[f'tls{i}'][0]&15==6 and syms[f'tls{i}'][4]==8
        assert syms[f'data{i}'][0]&15==1 and syms[f'data{i}'][4]==8
        assert syms[f'weak{i}'][0]>>4==2
        assert syms[f'alias{i}'][3]==syms[f'fn{i}'][3]
    types=[]
    for header,data in image['sections'].values():
        assert header[1]!=0x70000004,'ordinary image unexpectedly has AUTH_RELR'
        if header[1]==4 and header[2]&2:
            types += [r[1]&0xffffffff for r in struct.iter_unpack('<QQq',data)]
    assert not any(t==580 or 1041<=t<=1044 for t in types)
    assert 1030 in types,'ordinary initial-exec TLS must remain represented'
    assert 1032 in types,'ordinary IFUNC must retain its unsigned resolver record'
    return {'functions':128,'tls_objects':128,'weak_definitions':128,'aliases':128,
            'relocation_types':{str(t):types.count(t) for t in sorted(set(types))},
            'authenticated_records':0,'ordinary_ifunc':True}


def runtime(path, case, entry, corpus, env):
    qemu=shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
    if not qemu:raise RuntimeError('AArch64 QEMU is required for the runtime proof')
    executable=path
    if case.startswith('shared'):
        executable=path.parent/'runtime-proof'
        checked([reference_lld('ld.lld'),'--build-id=none','-dynamic-linker','/lib/ld-linux-aarch64.so.1',
                 '-rpath',str(path.parent)+':'+str(corpus),entry,path,'-o',executable],env)
    result=checked([qemu,'-L','/usr/aarch64-linux-gnu',executable],env)
    expected=sum(i+10 for i in range(128))
    assert result.stdout==struct.pack('<Q',expected),(path,result.stdout,expected)
    return {'emulator':qemu,'sum':expected,'exit_code':result.returncode,'stdout_hex':result.stdout.hex()}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline',nargs='?',type=Path)
    parser.add_argument('candidate',nargs='?',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--samples',type=int,default=15)
    parser.add_argument('--warmups',type=int,default=3)
    parser.add_argument('--cpu',type=int,default=94)
    parser.add_argument('--gate',type=float,default=1.01)
    parser.add_argument('--prepare-only',action='store_true')
    options=parser.parse_args();root=options.output.resolve();root.mkdir(exist_ok=True,parents=True)
    environment=controlled_environment();environment['BALD_CACHE']='off'
    corpus,objects,provider,entry=prepare(root,environment)
    cases={'shared':['-shared'],'shared-no-relax':['-shared','--no-relax'],'pie':['-pie','-dynamic-linker','/lib/ld-linux-aarch64.so.1']}
    corpus_facts={str(p):sha(p) for p in [*objects,provider,entry]}
    references={}
    for case,mode in cases.items():
        folder=root/'reference'/case;folder.mkdir(parents=True,exist_ok=True);output=folder/'libordinary.so'
        flags=[*mode,'--build-id=none','-rpath',corpus,*(['-soname','libordinary.so'] if case.startswith('shared') else [])]
        inputs=[*objects,provider,*([entry] if case=='pie' else [])]
        checked([reference_lld('ld.lld'),*flags,*inputs,'-o',output],environment)
        references[case]={'facts':facts(output),'runtime':runtime(output,case,entry,corpus,environment)}
    report={'created_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'cpu':options.cpu,
            'counter':'instructions:u','samples':options.samples,'warmups':options.warmups,'gate':options.gate,
            'objects':128,'harness_sha256':sha(Path(__file__)),'inputs':corpus_facts,'reference':str(reference_lld('ld.lld')),
            'reference_proofs':references,'environment':{k:environment.get(k) for k in ['LANG','LC_ALL','TZ','LD_PRELOAD','MALLOC_CONF']},'cells':[]}
    (root/'prepared.json').write_text(json.dumps(report,indent=2)+'\n')
    if options.prepare_only:
        print(root/'prepared.json');return
    if not options.baseline or not options.candidate:parser.error('baseline and candidate snapshot directories are required')
    os.sched_setaffinity(0,{options.cpu})
    arms={'baseline':options.baseline.resolve(),'candidate':options.candidate.resolve()}
    report['binaries']={arm:{name:{'path':str(folder/name),'sha256':sha(folder/name)} for name in ['bald','bald-elf']} for arm,folder in arms.items()}
    for frontend in ['bald-elf','bald']:
        for case,mode in cases.items():
            for route in ['cold','null']:
                cell={'frontend':frontend,'case':case,'route':route,'commands':{},'cache_env':{},'proofs':{},'rows':{a:[] for a in arms}}
                envs={};digests={};paths={}
                for arm,folder in arms.items():
                    directory=root/frontend/case/route/arm;directory.mkdir(parents=True,exist_ok=True)
                    driver=directory/'ld.lld';driver.unlink(missing_ok=True);driver.symlink_to(folder/frontend)
                    output=directory/'libordinary.so';paths[arm]=output
                    flags=['--no-fork','--threads=1','--stats',*mode,'--build-id=none','-rpath',str(corpus)]
                    if route=='null':flags+=['--incremental','--spare-program-headers=4']
                    if case.startswith('shared'):flags+=['-soname','libordinary.so']
                    inputs=[*objects,provider,*([entry] if case=='pie' else [])]
                    command=[str(driver),*map(str,flags),*map(str,inputs),'-o',str(output)]
                    envs[arm]=environment|{'BALD_CACHE':str(directory/'cache') if route=='null' else 'off'}
                    cell['commands'][arm]=command;cell['cache_env'][arm]=envs[arm]['BALD_CACHE']
                    for _ in range(options.warmups):checked(command,envs[arm])
                    cell['proofs'][arm]={'facts':facts(output),'runtime':runtime(output,case,entry,corpus,environment)}
                    digests[arm]=sha(output)
                assert cell['proofs']['baseline']==cell['proofs']['candidate']
                assert digests['baseline']==digests['candidate'],'ordinary output bytes changed'
                for sample in range(options.samples):
                    for arm in (['baseline','candidate'] if sample%2==0 else ['candidate','baseline']):
                        log=root/'perf.txt'
                        result=checked(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',log,'--',*cell['commands'][arm]],envs[arm])
                        match=re.search(r'^(\d+);[^\n]*instructions:u',log.read_text(),re.M)
                        if not match:raise RuntimeError('Missing perf instruction count')
                        actual_null=b'null-link:' in result.stderr
                        assert actual_null==(route=='null'),result.stderr.decode(errors='replace')
                        assert sha(paths[arm])==digests[arm]
                        cell['rows'][arm].append({'sample':sample,'instructions':int(match[1]),'actual_null':actual_null,'output_sha256':digests[arm]})
                cell['median']={arm:statistics.median(r['instructions'] for r in rows) for arm,rows in cell['rows'].items()}
                cell['ratio']=cell['median']['candidate']/cell['median']['baseline'];cell['pass']=cell['ratio']<=options.gate
                report['cells'].append(cell);(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
                print(frontend,case,route,f"{cell['ratio']:.6f}",flush=True)
    assert corpus_facts=={str(p):sha(p) for p in [*objects,provider,entry]}
    report['failed_cells']=[f"{c['frontend']}/{c['case']}/{c['route']}" for c in report['cells'] if not c['pass']]
    report['completed_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());(root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    raise SystemExit(bool(report['failed_cells']))


if __name__=='__main__':main()
