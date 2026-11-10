from pathlib import Path
import argparse,json,os,random,statistics,subprocess,time
if not __debug__:raise RuntimeError('benchmark requires Python assertions enabled')
p=Path(__file__).resolve().parent
parser=argparse.ArgumentParser();parser.add_argument('--copy',type=int);a=parser.parse_args()
copy_id=a.copy
base=p/'baseline-ld';new=p/'patched-ld'
blocks=100 if copy_id is None else 40
seed=340170 if copy_id is None else 3401700+copy_id
if copy_id is not None:base=p/f'copy-block-{copy_id}'/'baseline-ld';new=p/f'copy-block-{copy_id}'/'patched-ld'
env=dict(os.environ,BALD_CACHE='0',BALD_CACHE_CHILD='0',RAYON_NUM_THREADS='1')
qemu=os.environ.get('BALD_PERF_QEMU','qemu-aarch64')
results={}
for case,start,extra,lld in [('local-large','start',[],False),('local-large-near-script','alias-start',[str(p/'near.ld')],False),('local-large-overwrite','start',['-T',str(p/'overwrite.ld')],True)]:
 times={'baseline':[],'patched':[]};per_link={'baseline':[],'patched':[]}
 def mode_binary(name,binary):
  if not lld:return binary
  folder=binary.parent/(name+'-lld');folder.mkdir(exist_ok=True);link=folder/'ld.lld'
  if link.is_symlink():link.unlink()
  assert not link.exists();link.symlink_to(binary)
  return link
 commands={name:[str(mode_binary(name,binary)),'-m','aarch64linux','--threads=1','--no-fork','-static',str(p/'obj'/f'{start}.o'),'@'+str(p/'inputs.rsp'),*extra,'-o',str(p/f'{case}-{name}.out')] for name,binary in [('baseline',base),('patched',new)]}
 for name,cmd in commands.items():
  for _ in range(5):subprocess.run(cmd,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
  assert subprocess.run([qemu,cmd[-1]],stdout=subprocess.PIPE,stderr=subprocess.PIPE).returncode==42
 rng=random.Random(seed);order=['AB','BA']*(blocks//2);rng.shuffle(order)
 for i,seq in enumerate(order):
  for key in seq:
   name='baseline' if key=='A' else 'patched';samples=[]
   for _ in range(3):
    t=time.perf_counter_ns();subprocess.run(commands[name],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);samples.append((time.perf_counter_ns()-t)/1e6)
    out=subprocess.run([qemu,commands[name][-1]],stdout=subprocess.PIPE,stderr=subprocess.PIPE);assert out.returncode==42,(case,name,out.returncode,out.stderr.decode())
   times[name].append(statistics.mean(samples));per_link[name].append(samples)
  if i%10==0:print(case,i,flush=True)
 ratios=[b/a for a,b in zip(times['baseline'],times['patched'])]
 boots=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(10000))
 results[case]={'baseline_ms':statistics.median(times['baseline']),'patched_ms':statistics.median(times['patched']),'paired_ratio':statistics.median(ratios),'bootstrap95':[boots[249],boots[9749]],'raw':times,'per_link_ms':per_link,'batch_size':3,'order':order,'seed':seed,'blocks':blocks}
 print(case,json.dumps({k:v for k,v in results[case].items() if k not in ('raw','per_link_ms','order')}),flush=True)
 partial='results.json' if copy_id is None else f'copy-block-{copy_id}.json';(p/partial).write_text(json.dumps(results,indent=2)+'\n')
name='results.json' if copy_id is None else f'copy-block-{copy_id}.json';(p/name).write_text(json.dumps(results,indent=2)+'\n')
