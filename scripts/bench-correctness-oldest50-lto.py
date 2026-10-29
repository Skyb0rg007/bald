#!/usr/bin/env python3
"""Frozen full/ThinLTO final-link controls for ELF, Mach-O and WebAssembly.

Builds one 32-module noinline chain per port/mode, then measures direct objects
and alternating object/archive dependencies. Every timed pair uses the same
input bytes. Mach-O also proves and measures an actual null link. Index-only
artifacts have independent correctness coverage and are not timed here.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time

from bench_env import controlled_environment
from correctness_completion_support import macho
from correctness_elf_support import Elf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir',type=Path,required=True)
    parser.add_argument('--candidate-dir',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--reference-dir',type=Path,default=Path('/root/projects/bald/target/reference-lld/7adf2479d6108373'))
    parser.add_argument('--modules',type=int,default=32)
    parser.add_argument('--samples',type=int,default=15)
    parser.add_argument('--warmups',type=int,default=3)
    parser.add_argument('--cpu',type=int,default=None)
    parser.add_argument('--case',action='append',help='select an exact port-mode-input case for smoke checks')
    args=parser.parse_args()
    root=args.work.resolve();root.mkdir(parents=True,exist_ok=True)
    corpus=root/'corpus';corpus.mkdir(exist_ok=True)
    cpu=args.cpu if args.cpu is not None else max(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpu})
    environment=controlled_environment();environment['DEBUGINFOD_URLS']=''
    cold=dict(environment,BALD_CACHE='off')
    report=dict(status='running',started_utc=datetime.now(timezone.utc).isoformat(),cpu=cpu,
                metric='instructions:u',samples=args.samples,warmups=args.warmups,modules=args.modules,
                harness_sha256=digest(Path(__file__)),sources={},binaries={},inputs={},commands=[],cells=[],schedule=[],
                references={name:dict(path=str(args.reference_dir/name),sha256=digest(args.reference_dir/name)) for name in ['ld.lld','ld64.lld','wasm-ld']},
                limits=['One pinned linker thread, shipping defaults; fixed paired median instruction limit 1.01.',
                        'Cold disables Bald reuse and keeps filesystem pages warm; null requires a literal --stats null-link proof.',
                        'ELF pins --image-base=0x400000 in both arms to isolate the separately tested F1064 default change.',
                        'Mach-O pins install_name /out and keeps ad-hoc signing enabled; no output bytes are ignored.',
                        'Complete final output bytes must be stable and identical across arms; LLVM23 validates exported symbols and executable results.',
                        'Mach-O cannot execute on this Linux host; its output structure and entry export are checked against pinned ld64.lld.',
                        'Compiler-generated metadata may be port-specific; corpus and both snapshot manifests are hashed before/after.'])
    args.report=args.report.resolve()
    def save():
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(report,indent=2)+'\n')
    def run(command,env=cold,expected=0):
        command=list(map(str,command))
        result=subprocess.run(command,cwd=root,env=env,capture_output=True,timeout=180)
        report['commands'].append(dict(command=command,exit=result.returncode,stderr=result.stderr.decode(errors='replace')))
        if result.returncode!=expected:
            save();raise RuntimeError((command,result.returncode,result.stderr.decode(errors='replace')))
        return result
    arms={'baseline':args.baseline_dir.resolve(),'candidate':args.candidate_dir.resolve()}
    for arm,directory in arms.items():
        manifest=json.loads((directory/'artifacts.json').read_text())
        report['sources'][arm]=manifest['source']
        report['binaries'][arm]={}
        drivers=root/'drivers'/arm;drivers.mkdir(parents=True,exist_ok=True)
        for binary,flavor in [('bald-elf','ld.lld'),('bald-macho','ld64.lld'),('bald-wasm','wasm-ld')]:
            identity=digest(directory/binary)
            assert identity==manifest['binaries'][binary]['sha256']
            report['binaries'][arm][binary]=dict(path=str(directory/binary),sha256=identity)
            link=drivers/flavor
            if link.is_symlink():link.unlink()
            link.symlink_to(directory/binary)
    expected=1+sum(index%5+1 for index in range(args.modules))
    def check(port,path):
        if port=='elf':
            image=Elf(path);assert '_start' in image.symbols()
            run([path],expected=expected%256)
            return dict(exit=expected%256,entry=image.entry,text_sha256=hashlib.sha256(image.section_bytes(image.sections['.text'])).hexdigest())
        if port=='wasm':
            run(['node','-e','const fs=require("fs");WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance})=>{if(instance.exports.entry(1)!==Number(process.argv[2]))process.exit(1)}).catch(e=>{console.error(e);process.exit(1)});',path,expected])
            return dict(entry_argument=1,entry_result=expected)
        image=macho(path)
        assert '_entry' in image['symbols']
        assert any(command==0x1d for command,_ in image['commands']), 'missing ad-hoc code signature'
        text=image['sections'][('__TEXT','__text')]
        return dict(entry_symbol='_entry',text_bytes=text[1],text_sha256=hashlib.sha256(text[3]).hexdigest(),code_signature=True)
    report['tools']={name:run([name,'--version']).stdout.decode(errors='replace').splitlines()[0] for name in ['clang','llvm-ar','node','perf']}
    try:
        for port,target,flavor in [('elf','x86_64-linux-gnu','ld.lld'),('macho','x86_64-apple-macos11','ld64.lld'),('wasm','wasm32-unknown-unknown','wasm-ld')]:
            for mode in ['full','thin']:
                folder=corpus/(port+'-'+mode);folder.mkdir(exist_ok=True)
                objects=[]
                for index in range(args.modules):
                    source=folder/f'f{index}.c'
                    declaration=f'extern int f{index+1}(int);' if index+1<args.modules else ''
                    expression=f'f{index+1}(x)' if declaration else 'x'
                    source.write_text(declaration+f'\n__attribute__((noinline)) int f{index}(int x){{return {expression}+{index%5+1};}}\n')
                    obj=source.with_suffix('.o')
                    run(['clang','--target='+target,'-O2','-fno-asynchronous-unwind-tables','-fno-stack-protector','-flto='+mode,'-c',source,'-o',obj])
                    objects.append(obj)
                entry=folder/'entry.c';entry.write_text('extern int f0(int);int entry(int x){return f0(x);}\n')
                entry_object=entry.with_suffix('.o')
                run(['clang','--target='+target,'-O2','-fno-asynchronous-unwind-tables','-flto='+mode,'-c',entry,'-o',entry_object])
                archive=folder/'libchain.a';run(['llvm-ar','rcs',archive,*objects[::2]])
                base=[]
                if port=='elf':
                    startup=folder/'start.s';startup.write_text('.globl _start\n_start:mov $1,%edi;call entry;mov %eax,%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,"",@progbits\n')
                    start=folder/'start.o';run(['clang','-c',startup,'-o',start]);base=[start,entry_object]
                    flags=['--image-base=0x400000','-e','_start']
                elif port=='macho':
                    stub=folder/'system.tbd';stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\n...\n')
                    base=[entry_object];flags=['-arch','x86_64','-platform_version','macos','11','11','-dylib','-install_name','/out','-no_uuid','-adhoc_codesign',stub]
                else:base=[entry_object];flags=['--no-entry','--export=entry']
                report['inputs'].update({str(path.relative_to(corpus)):digest(path) for path in sorted(folder.rglob('*')) if path.is_file()})
                save()
                for form,inputs in [('objects',objects),('archive',[archive,*objects[1::2]])]:
                    case=f'{port}-{mode}-{form}'
                    if args.case and case not in args.case:continue
                    all_inputs=[*base,*inputs]
                    oracle=root/case/'reference';oracle.mkdir(parents=True,exist_ok=True)
                    reference_command=[args.reference_dir/flavor,*flags,*all_inputs,'-o',oracle/'out']
                    run(reference_command)
                    oracle_facts=check(port,oracle/'out')
                    report.setdefault('oracles',{})[case]=dict(command=list(map(str,reference_command)),sha256=digest(oracle/'out'),facts=oracle_facts)
                    for route in ['cold',*(['null'] if port=='macho' and form=='archive' else [])]:
                        commands={};envs={};rows={arm:[] for arm in arms}
                        for arm in arms:
                            destination=root/case/route/arm;destination.mkdir(parents=True,exist_ok=True)
                            control=[] if port=='wasm' else ['--no-fork']
                            control+=['--threads=1','--stats']
                            if port!='elf':control+=['--lto-library=/usr/lib/llvm-18/lib/libLTO.so']
                            if route=='null':control+=['--incremental']
                            commands[arm]=list(map(str,[root/'drivers'/arm/flavor,*control,*flags,*all_inputs,'-o',destination/'out']))
                            envs[arm]=dict(environment,BALD_CACHE=str(destination/'cache') if route=='null' else 'off')
                            # Warm direct and perf launcher routes separately; no measured retry.
                            for _ in range(args.warmups+1):run(commands[arm],envs[arm])
                            for warm in range(args.warmups+1):
                                run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',destination/f'warm-{warm}.perf','--',*commands[arm]],envs[arm])
                        for sample in range(args.samples):
                            order=['baseline','candidate'] if sample%2==0 else ['candidate','baseline']
                            report['schedule'].append(dict(case=case,route=route,sample=sample,order=order))
                            for arm in order:
                                destination=root/case/route/arm
                                counter=destination/f'sample-{sample}.perf'
                                start=time.perf_counter_ns()
                                linked=run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',counter,'--',*commands[arm]],envs[arm])
                                elapsed=(time.perf_counter_ns()-start)/1e6
                                stderr=linked.stderr.decode(errors='replace')
                                actual_null=re.search(r'(?m)^bald: null-link:\s+[0-9.]+\s+ms\b',stderr) is not None
                                if actual_null!=(route=='null'):raise RuntimeError((case,route,arm,'wrong route',stderr))
                                text=counter.read_text();counts=re.findall(r'(?m)^(\d+);[^\n]*instructions:u;',text)
                                if len(counts)!=1:raise RuntimeError(('invalid perf counter',text))
                                rows[arm].append(dict(sample=sample,instructions=int(counts[0]),perf_launcher_wall_ms=elapsed,null_route=actual_null,
                                                      output_sha256=digest(destination/'out'),stderr=stderr,perf_stat=text))
                        identities={row['output_sha256'] for values in rows.values() for row in values}
                        if len(identities)!=1:raise RuntimeError((case,route,'full final output bytes differ',identities))
                        facts={arm:check(port,Path(commands[arm][-1])) for arm in arms}
                        medians={arm:statistics.median(row['instructions'] for row in values) for arm,values in rows.items()}
                        ratio=medians['candidate']/medians['baseline']
                        report['cells'].append(dict(case=case,route=route,commands=commands,samples=rows,output_facts=facts,oracle_facts=oracle_facts,
                                                    median_instructions=medians,candidate_over_baseline=dict(instructions=ratio)))
                        print(case,route,f'{ratio:.8f}',flush=True);save()
        # Re-read every immutable artifact after all measurement and execution.
        report['binaries_after']={arm:{name:digest(Path(info['path'])) for name,info in binaries.items()} for arm,binaries in report['binaries'].items()}
        assert all(report['binaries_after'][arm][name]==info['sha256'] for arm,binaries in report['binaries'].items() for name,info in binaries.items())
        report['input_sha256_after']={name:digest(corpus/name) for name in report['inputs']}
        assert report['input_sha256_after']==report['inputs']
        report['median_instruction_limit']=1.01
        report['failed_instruction_cells']=[dict(case=cell['case'],route=cell['route'],ratio=cell['candidate_over_baseline']['instructions']) for cell in report['cells'] if cell['candidate_over_baseline']['instructions']>1.01]
        report['all_instruction_cells_pass']=not report['failed_instruction_cells']
        report['completed_utc']=datetime.now(timezone.utc).isoformat()
        report['status']='passed' if report['all_instruction_cells_pass'] else 'failed'
        save()
        if report['failed_instruction_cells']:raise SystemExit('median instruction limit exceeded')
    except BaseException as error:
        report['status']='failed';report['error']=str(error);save();raise


if __name__=='__main__':main()
