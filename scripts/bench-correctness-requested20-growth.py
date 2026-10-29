#!/usr/bin/env python3
"""Paired hardware controls for ordinary, script, ICF, merge and PE growth."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time
from bench_env import controlled_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'output']:
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=28)
    args = parser.parse_args()
    root = args.output.resolve();root.mkdir(parents=True, exist_ok=False)
    os.sched_setaffinity(0, {args.cpu})
    env = controlled_environment();env['BALD_CACHE'] = 'off'
    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=180)
        assert result.returncode == 0, (list(map(str,command)), result.returncode, result.stderr.decode(errors='replace'))
        return result
    def obj(name, source, target='x86_64-linux-gnu'):
        assembly = root/(name+'.s');assembly.write_text(source)
        output = assembly.with_suffix('.o');run(['clang', '--target='+target, '-c', assembly, '-o', output]);return output
    cases = []
    entry = '.globl _start\n.text\n_start:mov $60,%eax;xor %edi,%edi;syscall\n'
    for count in [64, 4096]:
        source = entry+'.data\n'+''.join(f'.globl g{i}\ng{i}:.quad {i+1}\n' for i in range(count))
        source += '.section .data.refs,"aw"\n'+''.join(f'.quad g{i}\n' for i in range(count))
        ordinary = obj('ordinary-'+str(count), source)
        merge = obj('merge-'+str(count), source+'.section .rodata.pool,"aMS",@progbits,1\n.globl pool\npool:.asciz "LIVE"\n.text\n.quad pool\n')
        for name, source_obj in [('ordinary',ordinary),('named-merge',merge)]:
            cases.append(('elf', name+'-'+str(count), [source_obj], []))
    for count in [4096, 65536]:
        pool=min(count,8192)
        source=entry+'.section .debug_str,"MS",@progbits,1\n.Lpool:\n'
        source+=''.join(f'.asciz "str-{i:08d}"\n' for i in range(pool))
        source+='.section .debug_info,"",@progbits\n'+''.join(f'.long .Lpool+{(i%pool)*13}\n' for i in range(count))
        cases.append(('elf','debug-merge-'+str(count),[obj('debug-merge-'+str(count),source)],[]))
    for count in [32, 256]:
        source = entry+''.join(f'.section .d{i},"aw"\n.quad {i+1}\n' for i in range(count))
        source_obj = obj('script-'+str(count),source)
        script = root/f'script-{count}.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '+''.join(f'.d{i} : {{ *(.d{i}) }} ' for i in range(count))+' }')
        cases.append(('elf','script-'+str(count),[source_obj],['-T',script]))
    for count in [64, 512]:
        source = entry+''.join(f'.section .d{i},"aw"\n.quad {i+1}\n' for i in range(32))
        source += ''.join(f'.section .orphan{i},"aw"\n.quad {i+1}\n' for i in range(count))
        script = root/'script-32.ld'
        cases.append(('elf','orphan-growth-'+str(count),[obj('orphan-growth-'+str(count),source)],['-T',script]))
    lto_start = obj('lto-entry', '.globl _start\n.text\n_start:call fill;call get;mov %eax,%edi;mov $60,%eax;syscall\n')
    native = root/'lto-native.c';native.write_text('int value[4];void fill(void){value[0]=42;}')
    native_obj=native.with_suffix('.o');run(['clang','-O1','-ffreestanding','-fno-pic','-fcommon','-c',native,'-o',native_obj])
    for mode in ['full','thin']:
        path=root/('lto-'+mode+'.c');path.write_text('int value[4];int get(void){return value[0];}')
        output=path.with_suffix('.o');run(['clang','-O1','-ffreestanding','-fno-pic','-fcommon','-flto' if mode=='full' else '-flto=thin','-c',path,'-o',output])
        cases.append(('lto','lto-common-'+mode,[lto_start,native_obj,output],['-plugin','/usr/lib/llvm-18/lib/LLVMgold.so']))
    for count in [128, 2048]:
        for retain in ['', 'R']:
            source = entry+''.join(f'.section .text.f{i},"ax{retain}",@progbits\n.globl f{i}\nf{i}:mov $7,%eax;ret\n' for i in range(count))
            cases.append(('lld','icf-'+(retain or 'plain')+'-'+str(count),[obj('icf-'+retain+str(count),source)],['--icf=all']))
    for count in [64, 2048]:
        source = '.globl mainCRTStartup\n.text\nmainCRTStartup:ret\n'+''.join(f'.section .text$f{i},"xr"\n.globl f{i}\nf{i}:ret\n.section .data$d{i},"dw"\n.quad f{i}\n' for i in range(count))
        cases.append(('pe','coff-'+str(count),[obj('coff-'+str(count),source,'x86_64-w64-mingw32')],['-m','i386pep','-e','mainCRTStartup']))
    pe_entry = obj('resources-entry','.globl mainCRTStartup\n.text\nmainCRTStartup:ret\n','x86_64-w64-mingw32')
    for count in [32, 512]:
        inputs=[]
        for half in range(2):
            path=root/f'resource-{count}-{half}.rc'
            path.write_text('\n'.join(f'{i+1+half*count} RCDATA {{ {i}, 7 }}' for i in range(count)))
            output=path.with_suffix('.o');run(['x86_64-w64-mingw32-windres',path,'-o',output]);inputs.append(output)
        cases.append(('pe','resources-'+str(count),[pe_entry,*inputs],['-m','i386pep','-e','mainCRTStartup']))
    report={'counter':'instructions:u','pairs':args.pairs,'cpu':args.cpu,'gate':'100 * candidate median < 101 * baseline median','rows':[],
            'harness_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'fixtures':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()},'binaries':{}}
    for binary in ['bald','bald-elf','bald-pe']:
        if binary == 'bald-pe': kinds=['pe']
        elif binary == 'bald-elf': kinds=['elf','lld','lto']
        else:kinds=['elf','lld','lto','pe']
        drivers={}
        for arm in ['baseline','candidate']:
            path=(getattr(args,arm)/binary).resolve()
            report['binaries'][arm+'-'+binary]=hashlib.sha256(path.read_bytes()).hexdigest()
            for flavor in ['ld','ld.lld']:
                directory=root/(arm+'-'+binary);directory.mkdir(exist_ok=True)
                alias=directory/flavor
                if not alias.exists():alias.symlink_to(path)
                drivers[arm,flavor]=alias
        for kind,name,inputs,flags in cases:
            if kind not in kinds:continue
            flavors=['ld','ld.lld'] if kind=='elf' else ['ld.lld'] if kind in ['lld','lto'] else ['ld']
            for flavor in flavors:
                commands={arm:[drivers[arm,flavor],'--no-fork','--threads=1',*flags,*inputs,'-o',root/(arm+'-out')] for arm in ['baseline','candidate']}
                for command in commands.values():run(command)
                counts={arm:[] for arm in commands};wall={arm:[] for arm in commands}
                for pair in range(args.pairs):
                    for arm in (['baseline','candidate'] if pair%2==0 else ['candidate','baseline']):
                        raw=root/f'{binary}-{flavor}-{name}-{pair}-{arm}.perf'
                        run(['perf','stat','-x,','-e','instructions:u','-o',raw,'--',*commands[arm]])
                        counts[arm].append(int(re.search(r'^(\d+),[^\n]*instructions:u',raw.read_text(),re.M)[1]))
                        start=time.perf_counter_ns();run(commands[arm]);wall[arm].append(time.perf_counter_ns()-start)
                ratio=statistics.median(counts['candidate'])/statistics.median(counts['baseline'])
                row={'binary':binary,'flavor':flavor,'case':name,'instructions':counts,'wall_ns':wall,'instruction_ratio':ratio,'pass':ratio<1.01,'commands':{arm:list(map(str,c)) for arm,c in commands.items()}}
                report['rows'].append(row);report['pass']=all(r['pass'] for r in report['rows'])
                (root/'report.json').write_text(json.dumps(report,indent=2)+'\n')
                print(binary,flavor,name,ratio,row['pass'],flush=True)
    return 0 if report['pass'] else 1

if __name__=='__main__':
    raise SystemExit(main())
