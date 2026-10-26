#!/usr/bin/env python3
"""Check supported GNU allocation and LLD overwrite behavior plus frontend restoration."""
import argparse,subprocess,tempfile,json,struct,os,hashlib
from pathlib import Path
from reference_lld import reference_lld

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    candidate=args.candidate.resolve()
    rows=[]
    def run(argv,cwd,cache='0'):
     env=dict(os.environ);env['BALD_CACHE']=cache
     if cache is None:env.pop('BALD_CACHE')
     r=subprocess.run(list(map(str,argv)),cwd=cwd,env=env,capture_output=True,timeout=60)
     return {'command':list(map(str,argv)),'status':r.returncode,'stderr':r.stderr.decode(errors='replace')}
    def decode(path):
     b=path.read_bytes();off=struct.unpack_from('<Q',b,40)[0];size,count,names=struct.unpack_from('<HHH',b,58);hs=[struct.unpack_from('<IIQQQQIIQQ',b,off+i*size) for i in range(count)];h=hs[names];strings=b[h[4]:h[4]+h[5]];names=[strings[h[0]:].split(b'\0')[0].decode() for h in hs];sections={name:{'type':h[1],'bytes':b[h[4]:h[4]+h[5]].hex()} for name,h in zip(names,hs) if name}
     symbols={}
     for h in hs:
      if h[1]!=2:continue
      tab=hs[h[6]];strings=b[tab[4]:tab[4]+tab[5]]
      for at in range(h[4],h[4]+h[5],h[9]):
       name,info,other,index,value,sz=struct.unpack_from('<IBBHQQ',b,at);name=strings[name:].split(b'\0')[0].decode()
       if name:symbols[name]={'index':index,'section':names[index] if index<len(names) else None,'value':value,'size':sz}
     return sections,symbols
    with tempfile.TemporaryDirectory() as d:
     p=Path(d)
     for name in ['ld','ld.lld']:(p/name).symlink_to(candidate)
     for name,source in [('common','.comm common,8,8\n'),('group','.section .text.foo,"axG",@progbits,foo,comdat\n.global foo\nfoo: ret\n')]:
      (p/(name+'.s')).write_text(source);assert run(['clang','-c',name+'.s','-o',name+'.o'],p)['status']==0
      directive='FORCE_COMMON_ALLOCATION' if name=='common' else 'FORCE_GROUP_ALLOCATION'
      for active in [False,True]:
       (p/'layout.ld').write_text(directive if active else '')
       row={'kind':name,'active':active}
       for label,linker in [('reference','/usr/bin/ld'),('candidate',p/'ld')]:
        image=p/label;record=run([linker,'-r','-T','layout.ld',name+'.o','-o',image],p);assert record['status']==0,record;secs,syms=decode(image)
        if name=='common':record['allocated']=syms['common']['index']!=0xfff2;assert record['allocated']==active,record
        else:record['groups']=sum(sec['type']==17 for sec in secs.values());assert record['groups']==int(not active),record
        row[label]=record
       rows.append(row)
     (p/'entry.s').write_text('.global _start\n.text\n_start: movzbl probe(%rip),%edi; mov $60,%eax; syscall\n');assert run(['clang','-c','entry.s','-o','entry.o'],p)['status']==0
     script='SECTIONS { . = 0x400000; .text : { *(.text) } .probe : ALIGN(0x1000) { probe = .; BYTE(1) } } OVERWRITE_SECTIONS { .probe : ALIGN(0x1000) { probe = .; BYTE(2) } }'
     (p/'layout.ld').write_text(script);row={'kind':'overwrite'}
     for label,linker in [('reference',reference_lld('ld.lld')),('candidate',p/'ld.lld')]:
      image=p/label;record=run([linker,'-T','layout.ld','entry.o','-o',image],p);assert record['status']==0,record;secs,syms=decode(image);record['probe_bytes']=secs['.probe']['bytes'];record['native_exit']=run([image],p)['status'];assert record['probe_bytes']=='02' and record['native_exit']==2,record;row[label]=record
     rows.append(row)
     # GNU-only -> LLD-error -> restored GNU at the same output/cache path.
     (p/'entry.s').write_text('.global _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n');assert run(['clang','-c','entry.s','-o','entry.o'],p)['status']==0
     (p/'layout.ld').write_text('LD_FEATURE("SANE_EXPR") SECTIONS { . = 0x400000; .text : { *(.text) } }')
     for mode,success in [('ld',True),('ld.lld',False),('ld',True)]:
      before=(p/'retained').read_bytes() if (p/'retained').exists() else None;record=run([p/mode,'-T','layout.ld','entry.o','-o','retained'],p,None);assert (record['status']==0)==success,record
      if success:
       assert run([p/'retained'],p)['status']==7
       fresh=run([p/mode,'-T','layout.ld','entry.o','-o','fresh'],p);assert fresh['status']==0;assert (p/'fresh').read_bytes()==(p/'retained').read_bytes()
      else:assert before==(p/'retained').read_bytes()
      rows.append({'kind':'retained-frontend','mode':mode,'record':record})
    report={'candidate_sha256':hashlib.sha256(candidate.read_bytes()).hexdigest(),'rows':rows};
    if args.output:
     args.output.parent.mkdir(parents=True,exist_ok=True)
     args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(len(rows),'extra cases pass')


if __name__ == "__main__":
    main()
