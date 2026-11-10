from pathlib import Path
import struct,json,sys
root=Path(sys.argv[1]);rows=[]
def facts(path):
 d=path.read_bytes();assert d[:6]==b'\x7fELF\x01\x02';at=struct.unpack_from('>I',d,32)[0];w,n=struct.unpack_from('>HH',d,46);ss=[struct.unpack_from('>10I',d,at+i*w)for i in range(n)];rels=[];syms={}
 for _,kind,flags,addr,off,size,link,info,align,entry in ss:
  if kind==4 and flags&2:
   for j in range(off,off+size,entry):
    place,wire,addend=struct.unpack_from('>IIi',d,j);rels.append(dict(address=place,type=wire&255,symbol=wire>>8,addend=addend))
  if kind==11:
   st=ss[link];names=d[st[4]:st[4]+st[5]]
   for j in range(off,off+size,entry):
    no,value,sz,info,other,sh=struct.unpack_from('>IIIBBH',d,j);name=names[no:].split(b'\0',1)[0].decode();syms[name]=dict(index=(j-off)//entry,value=value,type=info&15)
 assert len({r['address']for r in rels})==len(rels),(path,'duplicate dynamic relocation address',rels)
 assert all(r['type'] for r in rels),(path,'allocated but unfilled dynamic relocation',rels)
 return syms,rels
for image in sorted(root.glob('*.so')):
 facts(image)
for model in ['fpic','fPIC']:
 for policy in ['plain','full','functions','list']:
  for implementation in ['GNU','candidate']:
   path=root/(model+'-protected'+policy+implementation+'.so');syms,rels=facts(path);g=syms['g'];word=syms['lib_word']['value'];assert g['type']==10
   for record in rels:
    if record['type']==248:assert record['symbol']==0 and record['addend']==g['value'],(path,record,g)
   record=next(r for r in rels if r['address']==word)
   if policy=='plain':assert record['type']==1 and record['symbol']==g['index'] and record['addend']==0,(path,record,g)
   else:assert record['type']==248 and record['symbol']==0 and record['addend']==g['value'],(path,record,g)
   rows.append(dict(model=model,policy=policy,implementation=implementation,resolver=g,word=word,relocations=rels,wire_checks_passed=True))
(root/'wire-results.json').write_text(json.dumps(dict(rows=rows),indent=2)+'\n');print('protected wire rows',len(rows),'all passed')
