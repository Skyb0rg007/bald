#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute PE graph growth through inline proof promotion, with fresh-link oracles."""
import argparse,json,os,struct,subprocess,tempfile
from pathlib import Path
from script_support import load_script
pe=load_script('pe-emulate.py')
p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('control');p.add_argument('--output',required=True);a=p.parse_args();a.binary=str(Path(a.binary).resolve());a.control=str(Path(a.control).resolve());rows=[]
for arch in ['i686','x86_64','aarch64']:
 for thin in [False,True]:
  with tempfile.TemporaryDirectory(prefix='bald-inline-order-') as temporary:
   root=Path(temporary);(root/'scratch').mkdir()
   def run(args,fresh=False):
    r=subprocess.run(list(map(str,args)),cwd=root,env=dict(os.environ,BALD_CACHE='0' if fresh else str(root/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=120)
    assert r.returncode==0,(args,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
   def compile(name,body,output):
    (root/name).write_text(body);run(['clang','--target='+arch+'-pc-windows-msvc','-O1','-c',name,'-o',output])
   compile('entry.c','int provider(void); int entry(void){return provider();}','entry.obj')
   compile('padding.c','const unsigned char padding[131072]={1};','padding.obj')
   def archive(value):
    compile('provider.c',f'int provider(void){{return {value};}}','provider.obj')
    (root/'members.lib').unlink(missing_ok=True);run(['llvm-ar','crsDT' if thin else 'crsD','members.lib','provider.obj'])
   archive(41)
   units=[]
   for i in range(18):
    path=f'extra{i}.cgu.1234567.rcgu.o';compile(f'extra{i}.c',f'int extra{i}(void){{return {1000+i};}}',path);units.append(path)
   def link(count,fresh=False):
    flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','entry.obj','padding.obj','members.lib',*units[:count],'/out:scratch/fresh.exe' if fresh else '/out:out.exe']
    return run([a.control if fresh else a.binary,*flags],fresh)
   generation=None
   for count in range(19):
    log=link(count)
    assert ('patch-link:' in log) if count else ('patch-link:' not in log),(arch,thin,count,log)
    raw=(root/'cache.pe-incr').read_bytes()
    if raw[:8]==b'BPEBNDL1':raw=raw[struct.unpack_from('<Q',raw,8)[0]:]
    assert raw[:8] in [b'BPEINC15',b'BPEINC16'],(arch,thin,raw[:8])
    current=raw[16:32]
    if generation is None:generation=current
    assert generation==current,(arch,thin,count,'unexpected full-link generation')
    # The immutable fixed prefix keeps the cold proof; the current tail moves
    # to a sealed directory once the bounded cohort has outgrown inline storage.
    assert raw.count(b'PEORDI01')==(2 if count<=13 else 1),(arch,thin,count,raw.count(b'PEORDI01'))
    image=pe.parse((root/'out.exe').read_bytes())
    for i in range(count):
     needle=struct.pack('<II',0x52800000|((1000+i)<<5),0xd65f03c0) if arch=='aarch64' else b'\xb8'+struct.pack('<I',1000+i)+b'\xc3'
     assert any(needle in section.raw for section in image.sections),(arch,thin,count,i,'new function missing')
    result=pe.run(root/'out.exe');assert result.fault is None and result.exit_code==41,(arch,thin,count,result)
    if count in [0,13,14,18]:
     link(count,True);result=pe.run(root/'scratch/fresh.exe');assert result.fault is None and result.exit_code==41,result
    assert 'null-link:' in link(count),(arch,thin,count,'null route lost')
    rows.append(dict(arch=arch,thin=thin,extra_units=count,route='cold' if not count else 'patch',generation=current.hex(),executed=41,promoted=count>13))
   archive(77);log=link(18);assert 'patch-link:' in log,(arch,thin,log)
   link(18,True)
   for name in ['out.exe','scratch/fresh.exe']:
    result=pe.run(root/name);assert result.fault is None and result.exit_code==77,(arch,thin,name,result)
   rows.append(dict(arch=arch,thin=thin,route='patch',stage='archive edit after promotion',executed=77))
Path(a.output).write_text(json.dumps(rows,indent=2)+'\n');print(json.dumps(dict(cases=len(rows),architectures=3,archive_kinds=2)))
