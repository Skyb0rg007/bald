from pathlib import Path
import subprocess as S,sys,os,json,hashlib,struct
binary=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]);out.mkdir(exist_ok=True)
base=Path('/tmp/open53-fix5-ppc64-localentry');env=dict(os.environ,BALD_CACHE='0')
lld='/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
gnu='powerpc64le-linux-gnu-ld'
rows=[];checks=[]
def run(cmd):
 p=S.run(list(map(str,cmd)),capture_output=True,text=True,env=env);assert p.returncode==0,(cmd,p.stdout,p.stderr);return p.stdout
for mode,ref in [('ld',gnu),('ld.lld',lld)]:
 link=out/mode;link.unlink(missing_ok=True);link.symlink_to(binary)
 for kind,tool in [('candidate',link),('reference',ref),*([('baseline','/tmp/open53-baseline-debug-bald')] if mode=='ld' else [])]:
  image=out/(mode+'-'+kind);run([tool,'-e','_start','-T',base/'alias.t',base/'m.o','-o',image]);data=image.read_bytes();sho=struct.unpack_from('<Q',data,40)[0];n=struct.unpack_from('<H',data,60)[0]
  sections=[struct.unpack_from('<IIQQQQIIQQ',data,sho+64*i)for i in range(n)];syms={}
  for sec in sections:
   if sec[1]!=2:continue
   names=sections[sec[6]];strings=data[names[4]:names[4]+names[5]]
   for at in range(sec[4],sec[4]+sec[5],24):
    no,info,other,shndx,value,size=struct.unpack_from('<IBBHQQ',data,at);name=strings[no:strings.find(b'\0',no)].decode();syms[name]=(other,shndx,value)
  start=syms['_start'];section=sections[start[1]];at=section[4]+start[2]-section[3];word=struct.unpack_from('<I',data,at)[0];assert word>>26==18 and word&3==1
  disp=word&0x03fffffc;disp=disp-(1<<26)if disp&(1<<25)else disp
  offset=start[2]+disp-syms['target'][2]
  rows.append(dict(mode=mode,kind=kind,alias_localentry_bits=syms['alias'][0],call_offset_from_global_target=offset,output_sha256=hashlib.sha256(data).hexdigest(),symbols=run(['llvm-readelf','-sW',image]),disassembly=run(['llvm-objdump','-d',image])))
 for label in ['call_offset_from_global_target']:
  a=next(x for x in rows if x['mode']==mode and x['kind']=='candidate');b=next(x for x in rows if x['mode']==mode and x['kind']=='reference');checks.append(dict(check=mode+' '+label,passed=a[label]==b[label]))
 if mode=='ld.lld':checks.append(dict(check='LLD alias local-entry metadata matches reference0',passed=a['alias_localentry_bits']==b['alias_localentry_bits']==0))
 else:
  old=next(x for x in rows if x['mode']==mode and x['kind']=='baseline');checks.append(dict(check='GNU alias metadata and call entry unchanged vs5a baseline',passed=a['alias_localentry_bits']==old['alias_localentry_bits'] and a['call_offset_from_global_target']==old['call_offset_from_global_target']))
assert all(x['passed']for x in checks),checks
report=dict(binary=str(binary),binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),checks=checks,records=rows,limits='GNU alias symtab st_other0 differs GNU2.44 0x60 but is unchanged vs5a baseline; GNU call uses local-entry+8, LLD alias metadata0/call global-entry+0 match actual LLD23.')
(out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print('PPC alias4/4preservationchecksPASS')
