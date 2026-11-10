from pathlib import Path
import subprocess,os,re,random,statistics,json
p=Path(__file__).parent
env=dict(os.environ,BALD_CACHE='0',BALD_CACHE_CHILD='0',RAYON_NUM_THREADS='1')
rng=random.Random(340161)
order=['AB','BA']*30;rng.shuffle(order)
raw={'baseline':[],'patched':[]}
cmds={name:[str(p/f'{name}-ld'),'-static','@'+str(p/'inputs.rsp'),'-T',str(p/'insert.ld'),'--stats','-o',str(p/f'stats-{name}.out')] for name in raw}
def run(name):
 result=subprocess.run(cmds[name],env=env,capture_output=True,check=True)
 phases={m[0]:float(m[1]) for m in re.findall(r'^bald:\s*([a-z-]+):\s*([0-9.]+) ms',result.stderr.decode(),re.M)}
 assert 'layout' in phases,result.stderr
 assert subprocess.run([cmds[name][-1]]).returncode==42
 return phases
for name in raw:
 for _ in range(5):run(name)
for i,seq in enumerate(order):
 for letter in seq:
  name='baseline' if letter=='A' else 'patched'
  samples=[run(name) for _ in range(3)]
  raw[name].append(samples)
 if i%10==0: print('stats pair',i,flush=True)
summary={}
for phase in raw['baseline'][0][0]:
 vals={name:[statistics.mean(sample[phase] for sample in block) for block in raw[name]] for name in raw}
 ratios=[b/a for a,b in zip(vals['baseline'],vals['patched']) if a]
 boots=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(10000))
 summary[phase]={'baseline_ms':statistics.median(vals['baseline']),'patched_ms':statistics.median(vals['patched']),'paired_ratio':statistics.median(ratios),'bootstrap95':[boots[249],boots[9749]]}
print(json.dumps(summary,indent=2),flush=True)
(p/'stats-phases.json').write_text(json.dumps({'method':'60 balanced pair blocks, three --stats links per arm, CPU0, original binaries','order':order,'summary':summary,'raw':raw},indent=2)+'\n')
