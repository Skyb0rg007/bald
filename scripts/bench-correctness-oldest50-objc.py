#!/usr/bin/env python3
"""Enabled ObjC LTO controls: correct-equivalent old -all_load versus repaired -ObjC.

Every archive member defines an ObjC class or category. Both policies must
select every member and produce byte-identical final images. This supplement
leaves all fourteen ordinary LTO controls and their gates unchanged.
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
from bench_env import controlled_environment
from correctness_completion_support import macho


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['baseline-dir','candidate-dir','work','report']:parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--reference-dir',type=Path,default=Path('/root/projects/bald/target/reference-lld/7adf2479d6108373'))
    parser.add_argument('--pairs',type=int,default=8)
    parser.add_argument('--samples',type=int,default=15)
    parser.add_argument('--warmups',type=int,default=3)
    parser.add_argument('--cpu',type=int,default=86)
    parser.add_argument('--baseline-has-objc',action='store_true',help='compare -ObjC in both arms when the baseline already supports it')
    args=parser.parse_args();os.sched_setaffinity(0,{args.cpu})
    root=args.work.resolve();root.mkdir(parents=True,exist_ok=True);corpus=root/'corpus';corpus.mkdir(exist_ok=True)
    args.report=args.report.resolve();args.report.parent.mkdir(parents=True,exist_ok=True)
    env=dict(controlled_environment(),BALD_CACHE='off',DEBUGINFOD_URLS='')
    report=dict(status='running',started_utc=datetime.now(timezone.utc).isoformat(),harness_sha256=digest(Path(__file__)),
                cpu=args.cpu,pairs=args.pairs,samples=args.samples,warmups=args.warmups,metric='instructions:u',
                comparison_mode='matched-existing-objc' if args.baseline_has_objc else 'legacy-equivalent-policies',
                policies={'baseline':'-ObjC' if args.baseline_has_objc else '-all_load','candidate':'-ObjC','reference':'-ObjC'},artifacts={},inputs={},cells=[],commands=[],schedule=[],
                limits=['Identical -ObjC policies compare existing baseline support.' if args.baseline_has_objc else 'Distinct documented policies have exactly equivalent member selection for this fixed ObjC-only corpus.',
                        'Complete final bytes must match. Signing stays enabled; install_name /out pins both old and new signature identifiers to out.',
                        'Linux cannot load Mach-O or run its ObjC runtime. Extracted constant method machine code executes in bare ELF wrappers, natively on x86_64 and under QEMU on AArch64.',
                        'Pinned LLVM23 independently validates the class/category sections and those executable method results.',
                        'One pinned thread, cache disabled, three direct and perf launcher warmups, fifteen interleaved pairs, fixed 1.01 median-instruction ratio limit.'])
    def save():args.report.write_text(json.dumps(report,indent=2)+'\n')
    def run(command,expected=0):
        command=list(map(str,command));result=subprocess.run(command,cwd=root,env=env,capture_output=True,timeout=180)
        report['commands'].append(dict(command=command,exit=result.returncode,stderr=result.stderr.decode(errors='replace')))
        if result.returncode!=expected:save();raise RuntimeError((command,result.returncode,result.stderr.decode(errors='replace')))
        return result
    binaries={}
    for arm,directory in [('baseline',args.baseline_dir),('candidate',args.candidate_dir)]:
        directory=directory.resolve();manifest=json.loads((directory/'artifacts.json').read_text());binary=directory/'bald-macho'
        identity=digest(binary);assert identity==manifest['binaries']['bald-macho']['sha256']
        report['artifacts'][arm]=dict(source=manifest['source'],path=str(binary),sha256=identity,manifest_sha256=digest(directory/'artifacts.json'))
        driver=root/'drivers'/arm/'ld64.lld';driver.parent.mkdir(parents=True,exist_ok=True)
        if driver.is_symlink():driver.unlink()
        driver.symlink_to(binary);binaries[arm]=driver
    reference=args.reference_dir/'ld64.lld';report['reference']=dict(path=str(reference),sha256=digest(reference))
    report['tools']={name:run([name,'--version']).stdout.decode(errors='replace').splitlines()[0] for name in ['clang','llvm-ar','perf','qemu-aarch64-static','aarch64-linux-gnu-ld']}
    report['libLTO_sha256']=digest(Path('/usr/lib/llvm-18/lib/libLTO.so'))
    def facts(path,arch,methods,label):
        image=macho(path);symbols=image['symbols'];sections=image['sections']
        classes=[name for name in symbols if name.startswith('_OBJC_CLASS_$_Foo')];assert len(classes)==args.pairs
        for name in ['__objc_catlist','__objc_classlist']:assert sum(s[1] for (_,n),s in sections.items() if n==name)==8*args.pairs
        assert any(command==0x1d for command,_ in image['commands'])
        address,extent,_,text=sections[('__TEXT','__text')];folder=root/'execution'/label;folder.mkdir(parents=True,exist_ok=True)
        startup='.globl _start\n_start:\n';bodies=[];hashes={}
        for index,(method,expected) in enumerate(methods):
            offset=symbols[method][3]-address;code=text[offset:offset+(6 if arch=='x86_64' else 8)]
            if arch=='x86_64':
                assert len(code)==6 and code[0]==0xb8 and code[5]==0xc3 and int.from_bytes(code[1:5],'little')==expected,(method,code.hex())
                startup+=f'call method{index};cmp ${expected},%eax;jne fail\n'
            else:
                assert len(code)==8 and int.from_bytes(code[4:],'little')==0xd65f03c0
                word=int.from_bytes(code[:4],'little');assert word&0xffe0001f==0x52800000 and (word>>5)&0xffff==expected
                startup+=f'bl method{index};cmp w0,#{expected};b.ne fail\n'
            bodies.append(f'.balign 4\nmethod{index}:.byte '+','.join(str(b) for b in code)+'\n');hashes[method]=hashlib.sha256(code).hexdigest()
        if arch=='x86_64':startup+='xor %edi,%edi;mov $60,%eax;syscall\nfail:mov $1,%edi;mov $60,%eax;syscall\n'
        else:startup+='mov x0,#0;mov x8,#93;svc #0\nfail:mov x0,#1;mov x8,#93;svc #0\n'
        source=folder/'methods.s';source.write_text(startup+''.join(bodies));obj=folder/'methods.o';executable=folder/'methods'
        run(['clang','--target='+('x86_64-linux-gnu' if arch=='x86_64' else 'aarch64-linux-gnu'),'-c',source,'-o',obj])
        run(['/usr/bin/ld' if arch=='x86_64' else 'aarch64-linux-gnu-ld',obj,'-o',executable])
        run([executable] if arch=='x86_64' else ['qemu-aarch64-static','-cpu','max',executable])
        return dict(classes=len(classes),categories=args.pairs,methods=hashes,executed_method_count=len(methods),wrapper_sha256=digest(executable))
    try:
        for arch in ['x86_64','arm64']:
            for mode in ['full','thin']:
                case=arch+'-'+mode;folder=corpus/case;folder.mkdir(exist_ok=True);target=arch+'-apple-macos11'
                stub=folder/'system.tbd';stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ '+arch+'-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ '+arch+'-macos ]\n    symbols: [ __objc_empty_cache, _OBJC_CLASS_$_Bar ]\n...\n')
                native=folder/'native.s';native.write_text('.globl _native\n_native:ret\n');native_obj=native.with_suffix('.o');run(['clang','--target='+target,'-c',native,'-o',native_obj])
                objects=[];methods=[]
                for index in range(args.pairs):
                    sources=[('class'+str(index),'__attribute__((objc_root_class)) @interface Foo'+str(index)+' @end @implementation Foo'+str(index)+' +(int)value{return '+str(index+7)+';} @end',f'+[Foo{index} value]',index+7),
                             ('category'+str(index),'@interface Bar @end @interface Bar(Cat'+str(index)+') +(int)answer'+str(index)+'; @end @implementation Bar(Cat'+str(index)+') +(int)answer'+str(index)+'{return '+str(index+23)+';} @end',f'+[Bar(Cat{index}) answer{index}]',index+23)]
                    for name,code,method,expected in sources:
                        source=folder/(name+'.m');source.write_text(code);obj=source.with_suffix('.o')
                        run(['clang','--target='+target,'-O2','-fomit-frame-pointer','-flto='+mode,'-c',source,'-o',obj]);objects.append(obj);methods.append((method,expected))
                archive=folder/'objc.a';run(['llvm-ar','rcs',archive,*objects]);report['inputs'].update({str(p.relative_to(corpus)):digest(p) for p in sorted(folder.rglob('*')) if p.is_file()});save()
                flags=['-arch',arch,'-platform_version','macos','11','11','-dylib','-install_name','/out','-no_uuid','-adhoc_codesign',stub,native_obj,archive]
                oracle=root/case/'reference';oracle.mkdir(parents=True,exist_ok=True);run([reference,*flags,'-ObjC','-o',oracle/'out']);oracle_facts=facts(oracle/'out',arch,methods,case+'-reference')
                commands={};rows={arm:[] for arm in binaries}
                for arm,driver in binaries.items():
                    output=root/case/arm;output.mkdir(parents=True,exist_ok=True)
                    commands[arm]=list(map(str,[driver,'--no-fork','--threads=1','--stats','--lto-library=/usr/lib/llvm-18/lib/libLTO.so',*flags,report['policies'][arm],'-o',output/'out']))
                    for _ in range(args.warmups+1):run(commands[arm])
                    for i in range(args.warmups+1):run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',output/f'warm-{i}.perf','--',*commands[arm]])
                for sample in range(args.samples):
                    order=['baseline','candidate'] if sample%2==0 else ['candidate','baseline'];report['schedule'].append(dict(case=case,sample=sample,order=order))
                    for arm in order:
                        output=Path(commands[arm][-1]);counter=output.parent/f'sample-{sample}.perf';linked=run(['perf','stat','--no-big-num','-x',';','-e','instructions:u','-o',counter,'--',*commands[arm]])
                        assert b'null-link:' not in linked.stderr;text=counter.read_text();values=re.findall(r'(?m)^(\d+);[^\n]*instructions:u;',text);assert len(values)==1,text
                        rows[arm].append(dict(sample=sample,instructions=int(values[0]),output_sha256=digest(output),perf_stat=text,stderr=linked.stderr.decode(errors='replace')))
                assert len({r['output_sha256'] for values in rows.values() for r in values})==1,'full final image bytes differ'
                output_facts={arm:facts(Path(command[-1]),arch,methods,case+'-'+arm) for arm,command in commands.items()};medians={arm:statistics.median(r['instructions'] for r in values) for arm,values in rows.items()};ratio=medians['candidate']/medians['baseline']
                report['cells'].append(dict(case=case,route='cold-enabled-matched-policy' if args.baseline_has_objc else 'cold-enabled-equivalent-policy',commands=commands,samples=rows,median_instructions=medians,candidate_over_baseline=dict(instructions=ratio),output_facts=output_facts,reference_facts=oracle_facts,reference_sha256=digest(oracle/'out')));print(case,f'{ratio:.8f}',flush=True);save()
        report['input_sha256_after']={name:digest(corpus/name) for name in report['inputs']};assert report['input_sha256_after']==report['inputs']
        report['binary_sha256_after']={arm:digest(Path(info['path'])) for arm,info in report['artifacts'].items()};assert all(report['binary_sha256_after'][arm]==info['sha256'] for arm,info in report['artifacts'].items())
        report['median_instruction_limit']=1.01;report['failed_instruction_cells']=[dict(case=c['case'],ratio=c['candidate_over_baseline']['instructions']) for c in report['cells'] if c['candidate_over_baseline']['instructions']>1.01];report['all_instruction_cells_pass']=not report['failed_instruction_cells'];report['status']='passed' if report['all_instruction_cells_pass'] else 'failed';report['completed_utc']=datetime.now(timezone.utc).isoformat();save()
        if report['failed_instruction_cells']:raise SystemExit('enabled equivalent-policy instruction limit exceeded')
    except BaseException as error:report['status']='failed';report['error']=str(error);save();raise


if __name__=='__main__':main()
