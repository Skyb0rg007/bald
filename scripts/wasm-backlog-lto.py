#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Separate cold/warm LTO cache measurements, including retired-object pressure."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from wasm_measure import measure
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--directory',type=Path,required=True)
p.add_argument('--linker',type=Path,required=True)
p.add_argument('--clang',type=Path,required=True)
p.add_argument('--report',type=Path,required=True)
p.add_argument('--samples',type=int,default=5)
p.add_argument('--retirement',action='store_true')
a=p.parse_args()
d=a.directory.resolve(); d.mkdir(parents=True,exist_ok=True)
env={**os.environ,'RAYON_NUM_THREADS':'2','LC_ALL':'C'}
tool=str(a.linker.resolve())
report={'cpu_affinity':sorted(os.sched_getaffinity(0)), 'binary_sha256':hashlib.sha256(Path(tool).read_bytes()).hexdigest(),
        'scope':'warm filesystem; cold/warm persistent ThinLTO cache; worker process is new on every link; full LTO has no object-cache flag', 'cases':[]}
for mode in ('full','thin'):
    inputs=[]
    for unit in range(4):
        src=d/f'{mode}-{unit}.c'
        src.write_text('\n'.join(f'__attribute__((noinline{",used" if a.retirement else ""})) int f{unit}_{i}(int x){{return x+{i};}}' for i in range(500 if a.retirement else 3000))+
                       ('\nextern int f1_21(int); int result(void){return f1_21(21);}' if unit==0 else ''))
        if a.retirement and unit==0:
            src.write_text(src.read_text()+'\n__int128 divide(__int128 a, __int128 b){return a/b;}')
        obj=src.with_suffix('.bc')
        subprocess.run([str(a.clang),'--target=wasm32',*(['-mno-bulk-memory'] if a.retirement else []),*(['-O0','-Xclang','-disable-O0-optnone'] if a.retirement else ['-O2']),'-flto='+mode,'-c',str(src),'-o',str(obj)],check=True,env=env)
        inputs.append(str(obj))
    if a.retirement:
        native=d/'late.c';native.write_text('__attribute__((weak)) int f1_21(int x){return x+99;} __int128 __divti3(__int128 a,__int128 b){return a;}')
        subprocess.run([str(a.clang),'--target=wasm32','-O1','-fno-builtin','-c',str(native),'-o',str(d/'late.o')],check=True,env=env)
        subprocess.run([str(a.clang.with_name('llvm-ar')),'rcs',str(d/'late.a'),str(d/'late.o')],check=True,env=env)
        inputs += [str(d/'late.a'),'--export=divide']
    cache=d/(mode+'-cache'); output=d/'out.wasm'
    command=[tool,'--threads=2','--thinlto-jobs=2','--no-entry','--export=result',*inputs,'-o',str(output)]
    if mode=='thin':command+=['--thinlto-cache-dir='+str(cache)]
    selected=subprocess.run(command+['--verbose'],check=True,env=env,text=True,capture_output=True)
    assert 'bald-wasm: using LTO backend' in selected.stderr, selected.stderr
    hashes={}
    for state in ('cold','warm'):
        def prepare(name,metric,sample):
            if state=='cold':shutil.rmtree(cache,ignore_errors=True)
        prepare(None,None,0)
        subprocess.run(command+['--time-trace='+str(d/f'{mode}-{state}-phases.json')],check=True,env=env)
        subprocess.run(['node','-e','WebAssembly.instantiate(require("fs").readFileSync(process.argv[1]),{}).then(({instance})=>{if(instance.exports.result()!==42)process.exit(1)}).catch(()=>process.exit(1))',str(output)],check=True)
        hashes[state]=hashlib.sha256(output.read_bytes()).hexdigest()
        trace=json.loads((d/f'{mode}-{state}-phases.json').read_text())
        worker_events=[e for e in trace['traceEvents'] if e.get('name')=='wasm-lto-adapter']
        assert all('child cpu ms' in e['args'] for e in worker_events), trace
        assert sum(e['args']['child cpu ms'] for e in worker_events)>0, trace
        if a.retirement:
            assert sum(e.get('name')=='wasm-lto-adapter' for e in trace['traceEvents']) >= 2, trace
        cache_before={x.name:hashlib.sha256(x.read_bytes()).hexdigest() for x in cache.glob('*') if x.is_file() and x.suffix!='.timestamp'}
        cache_times_before={x.name:x.stat().st_mtime_ns for x in cache.glob('llvmcache-*')}
        result=measure({'bald':command},output,a.samples,env,rss_samples=a.samples,prepare=prepare)
        cache_after={x.name:hashlib.sha256(x.read_bytes()).hexdigest() for x in cache.glob('*') if x.is_file() and x.suffix!='.timestamp'}
        cache_times_after={x.name:x.stat().st_mtime_ns for x in cache.glob('llvmcache-*')}
        if mode=='thin' and state=='warm':
            assert cache_before and cache_before==cache_after
            assert cache_times_before==cache_times_after, 'warm links rewrote cached objects'
        report['cases'].append({'mode':mode,'state':state,'results':result,'cache_entries_before':cache_before,'cache_entries_after':cache_after,'cache_mtime_before':cache_times_before,'cache_mtime_after':cache_times_after,
                                'trace':json.loads((d/f'{mode}-{state}-phases.json').read_text()),'output_sha256':hashes[state]})
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,indent=2)+'\n')
        print(mode,state,result['bald']['median_instructions'],flush=True)
    assert hashes['cold']==hashes['warm']
