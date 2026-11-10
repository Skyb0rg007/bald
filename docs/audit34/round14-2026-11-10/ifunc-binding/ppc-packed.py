from pathlib import Path
import subprocess,os,json,sys,hashlib,struct
p=Path(sys.argv[2]);p.mkdir(exist_ok=False);candidate=Path(sys.argv[1]).resolve();before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();(p/'ld').symlink_to(candidate);env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1');gnu='/workspace/.bald-tools/cross-binutils-2.44/usr/bin/powerpc-linux-gnu-ld.bfd';rows=[]
def run(cmd):
 cmd=list(cmd)
 if str(cmd[0])==str(p/'ld'):cmd=cmd[:1]+['--no-fork','--threads=1']+cmd[1:]
 q=subprocess.run(list(map(str,cmd)),cwd=p,env=env,capture_output=True);assert q.returncode==0,(cmd,q.stderr.decode());return q
source='static int impl(void){return7;}static void*res(void){return(void*)impl;}__attribute__((visibility("protected")))int g(void)__attribute__((ifunc("res")));void*lib_word=(void*)g;void*lib_addr(void){void*x=(void*)g;__asm__ volatile(""::"r"(x));return x;}\n'.replace('return7','return 7')
def facts(path):
 data=path.read_bytes();assert data[:6]==b'\x7fELF\x01\x02';at=struct.unpack_from('>I',data,32)[0];width,count=struct.unpack_from('>HH',data,46);sections=[struct.unpack_from('>10I',data,at+i*width)for i in range(count)];relr=[];relas=[];word=None;resolver=None
 for section in sections:
  name,kind,flags,addr,offset,size,link,info,align,entry=section
  if kind==4 and flags&2:
   for j in range(offset,offset+size,entry):
    place,record,addend=struct.unpack_from('>IIi',data,j);relas.append(dict(address=place,type=record&255,symbol=record>>8,addend=addend))
  if kind==19:
   cursor=0
   for j in range(offset,offset+size,4):
    value=struct.unpack_from('>I',data,j)[0]
    if value&1:
     relr += [cursor+i*4 for i in range(31)if value&(1<<(i+1))];cursor+=124
    else:relr.append(value);cursor=value+4
  if kind==11:
   st=sections[link];names=data[st[4]:st[4]+st[5]]
   for j in range(offset,offset+size,entry):
    no,value,sz,info,other,sh=struct.unpack_from('>IIIBBH',data,j);name=names[no:].split(b'\0',1)[0]
    if name==b'lib_word':word=value
    if name==b'g':resolver=(info&15,value)
 addresses=[r['address']for r in relas];irel=[r for r in relas if r['type']==248]
 assert len(set(addresses))==len(addresses),(path,'duplicate dynamic address',relas)
 assert not set(relr)&set(addresses),(path,'RELR overlaps RELA',relr,relas)
 assert resolver and resolver[0]==10
 record=next(r for r in relas if r['address']==word)
 assert record['type']==248 and record['symbol']==0 and record['addend']==resolver[1],(path,record,resolver)
 return dict(relr_addresses=relr,relocations=relas,protected_resolver=resolver,word=word,wire_checks_passed=True)
for model in ['-fpic','-fPIC']:
 base=model[1:];(p/(base+'.c')).write_text(source);run(['clang','--target=powerpc-linux-gnu','-O1',model,'-msecure-plt','-ffreestanding','-fno-asynchronous-unwind-tables','-c',base+'.c','-o',base+'.o'])
 for policy,args in [('full',['-Bsymbolic']),('functions',['-Bsymbolic-functions'])]:
  for implementation,ld in [('GNU',gnu),('candidate',p/'ld')]:
   image=base+policy+implementation+'.so';linked=run([ld,'-shared','-z','pack-relative-relocs','-soname',image,base+'.o',*args,'-o',image]);row=dict(model=model,policy=policy,implementation=implementation,link_stderr=linked.stderr.decode(),facts=facts(p/image));rows.append(row);print(model,policy,implementation,len(row['facts']['relr_addresses']),'RELR',len(row['facts']['relocations']),'RELA')
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(p/'results.json').write_text(json.dumps({'candidate':str(candidate),'candidate_sha256':before,'rows':rows},indent=2)+'\n')
