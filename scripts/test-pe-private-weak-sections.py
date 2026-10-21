"""Replay selected private weak section offsets and moved contribution bodies."""
import json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from script_support import load_script
pe = load_script('pe-emulate.py')
binary = str(Path(sys.argv[1]).resolve())
rows = []
for machine in ['i686', 'x86_64', 'aarch64']:
 for storage in ['object', 'archive', 'thin']:
  for duplicate in [False, True]:
   with tempfile.TemporaryDirectory(prefix='bald-private-section-') as directory:
    d = Path(directory); (d/'scratch').mkdir(); pre = '_' if machine == 'i686' else ''
    def run(args, fresh=False):
     result = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'), RAYON_NUM_THREADS='1', BALD_THREADS='1'), capture_output=True, timeout=90)
     assert result.returncode == 0, result.stderr.decode()
     return result.stderr.decode()
    def compile(name, source):
     (d/(name+'.s')).write_text(source)
     run(['clang', '-target', machine+'-pc-windows-msvc', '-c', name+'.s', '-o', name+'.obj'])
    pointer = '.long' if machine == 'i686' else '.quad'
    code = 'adrp x0,slot\nldr x0,[x0,:lo12:slot]\nldr w0,[x0]\nret' if machine == 'aarch64' else 'movq slot(%rip),%rax\nmovl (%rax),%eax\nret' if machine == 'x86_64' else 'movl slot,%eax\nmovl (%eax),%eax\nret'
    compile('entry', f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.data\nslot:{pointer} {pre}weak\n{pointer} {pre}owner_first\n{pointer} {pre}owner_second\n')
    flags = ['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','entry.obj', *(['first.obj','second.obj'] if storage == 'object' else ['members.lib']), *(['/lld-allow-duplicate-weak'] if duplicate else [])]
    generation = None
    for step, offset in enumerate([0,4,8,0,8,4]):
     for name in ['first','second']:
      compile(name, f'.data\n.globl {pre}owner_{name}\n{pre}owner_{name}:.long 0\n.section .rdata$private,"dr"\n.long 7,9,11\n.zero {16384 if step in [2,3] else 0}\n.weak {pre}weak\n' if name=='first' or duplicate else f'.data\n.globl {pre}owner_{name}\n{pre}owner_{name}:.long 0\n')
      data=bytearray((d/(name+'.obj')).read_bytes()); table,count=struct.unpack_from('<II',data,8); index=0; fallback=None
      if name=='second' and not duplicate: continue
      sections=struct.unpack_from('<H',data,2)[0]
      # Resolve long section names through the COFF string table.
      strings=table+count*18
      weak_section=next(si+1 for si in range(sections) if (lambda raw: data[strings+int(raw[1:].rstrip(b'\0')):].split(b'\0',1)[0] if raw.startswith(b'/') else raw.rstrip(b'\0'))(data[20+si*40:28+si*40])==b'.rdata$private')
      while index<count:
       at=table+index*18; aux=data[at+17]
       if data[at+16]==105: fallback=struct.unpack_from('<I',data,at+18)[0]
       index+=1+aux
      assert fallback is not None
      at=table+fallback*18; struct.pack_into('<Ih',data,at+8,offset if name=='first' else 4,weak_section); data[at+16]=3
      (d/(name+'.obj')).write_bytes(data)
     if storage != 'object':
      if (d/'members.lib').exists(): (d/'members.lib').unlink()
      run(['llvm-ar','rcsT' if storage=='thin' else 'rcs','members.lib','first.obj','second.obj'])
     log=run([binary,*flags,'/out:out.exe']); run([binary,*flags,'/out:scratch/full.exe'],True)
     expected=[7,9,11][offset//4]
     for relocate in [False,True]:
      for output in ['out.exe','scratch/full.exe']:
       observed=pe.run(d/output,relocate=relocate)
       assert observed.fault is None and observed.exit_code==expected,(machine,storage,duplicate,step,relocate,output,observed,log)
     if step: assert 'patch-link:' in log,(machine,storage,duplicate,step,log)
     assert 'null-link:' in run([binary,*flags,'/out:out.exe'])
     now=(d/'cache').read_bytes()[44:60]
     if generation is None: generation=now
     else: assert now==generation,(machine,storage,duplicate,step,'unexpected full generation')
     row=dict(machine=machine,storage=storage,duplicate=duplicate,step=step,offset=offset,expected=expected,native='patch-link:' in log,log=log); rows.append(row); print(json.dumps(row),flush=True)
print(json.dumps(dict(status='private_weak_section_offsets_and_growth_native_full_rebased_oracles_clear',rows=rows),indent=2))
