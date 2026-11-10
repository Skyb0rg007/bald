import subprocess,os,time,random,statistics,json
from pathlib import Path
p=Path(__file__).parent
base=p/'baseline-ld'
new=p/'patched-ld'
env=dict(os.environ,BALD_CACHE='0',BALD_CACHE_CHILD='0',RAYON_NUM_THREADS='1')
results={}
for case,extra in [('full',[]),('insert',['-T',str(p/'insert.ld')])]:
    times={'baseline':[],'patched':[]}
    commands={name:[str(binary),'-static','@'+str(p/'inputs.rsp'),*extra,'-o',str(p/f'{case}-{name}.out')] for name,binary in [('baseline',base),('patched',new)]}
    for name,cmd in commands.items():
        subprocess.run(cmd,env=env,check=True,stdout=subprocess.DEVNULL)
        r=subprocess.run([cmd[-1]])
        assert r.returncode==42,(case,name,r.returncode)
    rng=random.Random(34015)
    order=['AB','BA']*20;rng.shuffle(order)
    for i,seq in enumerate(order):
        for k in seq:
            name='baseline' if k=='A' else 'patched'
            t=time.perf_counter_ns()
            subprocess.run(commands[name],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            times[name].append((time.perf_counter_ns()-t)/1e6)
            assert subprocess.run([commands[name][-1]]).returncode == 42
        if i%10==0: print(case,i,flush=True)
    ratios=[b/a for a,b in zip(times['baseline'],times['patched'])]
    boots=[]
    for _ in range(10000):
        boots.append(statistics.median(rng.choices(ratios,k=len(ratios))))
    boots.sort()
    results[case]={'baseline_ms':statistics.median(times['baseline']),'patched_ms':statistics.median(times['patched']),'paired_ratio':statistics.median(ratios),'bootstrap95':[boots[249],boots[9749]],'raw':times,'order':order}
    print(case,json.dumps({k:v for k,v in results[case].items() if k not in ('raw','order')}),flush=True)
(p/'results.json').write_text(json.dumps(results,indent=2)+'\n')
