"""Check every original GOT pair computes its actual named ELF target exactly."""
import collections,json,struct,sys
from pathlib import Path

def check(path):
 d=Path(path).read_bytes();assert d[:6]==b'\x7fELF\x02\x01'
 assert struct.unpack_from('<H',d,18)[0]==258
 shoff=struct.unpack_from('<Q',d,40)[0];stride,num,strings=struct.unpack_from('<HHH',d,58)
 hs=[struct.unpack_from('<IIQQQQIIQQ',d,shoff+i*stride) for i in range(num)]
 raw=lambda h:d[h[4]:h[4]+h[5]]
 names=raw(hs[strings]);cstring=lambda b,n:b[n:b.index(0,n)].decode()
 sections={cstring(names,h[0]):h for h in hs}
 syms={}
 for h in hs:
  if h[1]!=2:continue
  st=raw(hs[h[6]])
  for at in range(h[4],h[4]+h[5],h[9]):
   name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',d,at)
   if name:syms[cstring(st,name)]=(value,size,info,other,section)
 text=sections['.text'];code=raw(text);sx=lambda value,bits:(value^(1<<(bits-1)))-(1<<(bits-1))
 targets=[]
 for i in range(1024):
  high,low=struct.unpack_from('<II',code,i*8)
  assert high&0xfe000000==0x1a000000,(i,hex(high))
  assert low&0xffc00000==0x02c00000,(i,hex(low),'near pairs must retain PC-relative addi optimization')
  assert high&31==low&31==(low>>5)&31
  address=(((text[3]+i*8)&~4095)+(sx((high>>5)&0xfffff,20)<<12)+sx((low>>10)&0xfff,12))&((1<<64)-1)
  target=syms['target'+str(i)];assert target[1]==8 and target[3]&3==2
  assert target[2]&15==1, 'every target must remain STT_OBJECT'
  owner=hs[target[4]];offset=target[0]-owner[3]
  assert owner[1]==1 and owner[2]&2 and 0<=offset<=owner[5]-8
  assert struct.unpack_from('<Q',raw(owner),offset)[0]==i, ('target payload changed',i)
  assert address==target[0],(i,hex(address),hex(target[0]))
  targets.append(target[0])
 got=sections.get('.got');size=0 if got is None else got[5]
 if size:
  assert got[1]==1 and got[2]&3==3 and got[8]==8 and size==8192
  actual=struct.unpack('<1024Q',raw(got))
  assert collections.Counter(actual)==collections.Counter(targets),'every reserved GOT slot must hold exactly one target address'
 assert syms['_start'][0]==text[3]
 return dict(path=str(path),pairs=1024,addi_pairs=1024,got_size=size,targets_exact=True,target_payloads_exact=True)
if __name__=='__main__':
 for p in sys.argv[1:]:print(json.dumps(check(p)))
