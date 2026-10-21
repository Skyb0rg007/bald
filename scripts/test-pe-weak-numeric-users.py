"""A previously losing private zero weak default must participate in election."""
import json,os,shutil,struct,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from script_support import load_script
pe=load_script('pe-emulate.py')
binary=str(Path(sys.argv[1]).resolve());control=str(Path(sys.argv[2]).resolve());negative='--expect-stale-loser' in sys.argv
rows=[]
for target,strong in [(t,s) for t in ['i686','x86_64','aarch64'] for s in ([False] if negative else [False,True])]:
 with tempfile.TemporaryDirectory(prefix='bald-private-loser-') as directory:
  d=Path(directory);(d/'scratch').mkdir();pre='_' if target=='i686' else ''
  def run(args,fresh=False):
   r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
   assert r.returncode==0,r.stderr.decode();return r.stderr.decode()
  code='adrp x0,slot\nldr w0,[x0,:lo12:slot]\nret' if target=='aarch64' else 'movl slot(%rip),%eax\nret' if not pre else 'movl $slot,%eax\nmovl (%eax),%eax\nret'
  (d/'entry.s').write_text(f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.section .rdata,"dr"\nslot:.long {pre}weak\n.data\n{'.long' if pre else '.quad'} {pre}entry\n')
  run(['clang','-target',target+'-pc-windows-msvc','-c','entry.s','-o','entry.obj'])
  shutil.copy2(d/'entry.obj',d/'entry-normal.obj')
  if not negative:
   (d/'entry-extra.s').write_text((d/'entry.s').read_text()+f'.data\n.globl {pre}irrelevant\n{pre}irrelevant:.long 0\n')
   run(['clang','-target',target+'-pc-windows-msvc','-c','entry-extra.s','-o','entry-extra.obj'])
  seeds=[]
  for name,storage in [('first',2),('second',3),*([('alternate',3)] if not negative else [])]:
   (d/(name+'.s')).write_text(f'.data\n'+('scratch:' if name=='alternate' else '')+f'.long 0\n.weak {pre}weak\n')
   run(['clang','-target',target+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
   data=bytearray((d/(name+'.obj')).read_bytes());table,count=struct.unpack_from('<II',data,8);index=0;fallback=None
   while index<count:
    at=table+index*18;aux=data[at+17]
    if data[at+16]==105:fallback=struct.unpack_from('<I',data,at+18)[0]
    index+=1+aux
   assert fallback is not None
   at=table+fallback*18
   assert struct.unpack_from('<h',data,at+12)[0]==-1, (target,name,'not ABS')
   struct.pack_into('<I',data,at+8,0);data[at+16]=storage
   (d/(name+'.obj')).write_bytes(data);seeds.append((data,at))
  passive=[]
  for n in range(256):
   name=f'passive-{n:04}.obj';(d/name).write_bytes(seeds[1][0]);passive.append(name)
  flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/lld-allow-duplicate-weak','entry.obj','first.obj','second.obj']
  if strong:
   (d/'strong.s').write_text(f'.globl {pre}weak\n.set {pre}weak,7\n');run(['clang','-target',target+'-pc-windows-msvc','-c','strong.s','-o','strong.obj']);flags.append('strong.obj')
  flags.extend(passive)
  values=[0,7] if negative else [0,7,0,11,0,17,0]
  generation=None
  for step,value in enumerate(values):
   if not negative:shutil.copy2(d/('entry-extra.obj' if step in [2,3] else 'entry-normal.obj'),d/'entry.obj')
   data,at=seeds[2 if not negative and step in [1,2,5,6] else 1];current=bytearray(data);struct.pack_into('<I',current,at+8,value);(d/'second.obj').write_bytes(current)
   tracing=step in [1,3,5]
   command=[binary,*flags,'/out:out.exe']
   if tracing:command=['strace','-f','-qq','-e','trace=openat','-o',str(d/'opens.log'),*command]
   log=run(command)
   if tracing:
    trace=(d/'opens.log').read_text()
    assert 'passive-' not in trace,('declaration-only providers were reopened',target,strong,step,trace)
   run([control,*flags,'/out:scratch/control.exe'],True)
   expected=7 if strong else value
   actual=pe.run(d/'out.exe');fresh=pe.run(d/'scratch/control.exe')
   assert fresh.fault is None and fresh.exit_code==expected,(target,step,fresh)
   for rebased in [False,True]:
    reference=pe.run(d/'scratch/control.exe',relocate=rebased)
    observed=pe.run(d/'out.exe',relocate=rebased)
    assert reference.fault is None and reference.exit_code==expected,(target,step,reference)
    if not negative:assert observed.fault is None and observed.exit_code==expected,(target,step,rebased,observed)
   row=dict(machine=target,strong=strong,step=step,value=value,actual=actual.exit_code,fault=str(actual.fault),native='patch-link:' in log,log=log)
   rows.append(row);print(json.dumps(row),flush=True)
   if negative and step:
    assert actual.fault is None and actual.exit_code==0 and row['native'],('expected stale native loser not reproduced',row)
   else:
    if step:assert 'patch-link:' in log,log
    assert actual.fault is None and actual.exit_code==expected,row
    assert 'null-link:' in run([binary,*flags,'/out:out.exe'])
    now=(d/'cache').read_bytes()[44:60]
    if generation is None:generation=now
    else:assert now==generation,('unexpected full generation',target,strong,step)
print(json.dumps(dict(status='expected_stale_losing_private_default_reproduced' if negative else 'private_losing_default_semantics_clear',rows=rows),indent=2))
