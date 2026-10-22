"""AArch64 unchanged branch fields at a resized section's clipped window."""
from pathlib import Path
import argparse,json,os,struct,subprocess,tempfile
import unicorn as uc
from unicorn import arm64_const as reg
p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--output',type=Path);p.add_argument('--allow-fallback',action='store_true');a=p.parse_args();binary=str(a.binary.resolve());rows=[]
def execute(path):
    image=path.read_bytes();big=image[5]==2;order='>' if big else '<'
    entry,phoff=struct.unpack_from(order+'QQ',image,24)
    size,count=struct.unpack_from(order+'HH',image,54)
    machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM | (uc.UC_MODE_BIG_ENDIAN if big else 0))
    segments=[];ranges=[]
    for index in range(count):
        at=phoff+index*size
        if struct.unpack_from(order+'I',image,at)[0]!=1:continue
        offset,address,_,filesz,memsz=struct.unpack_from(order+'QQQQQ',image,at+8)
        segments.append((address,memsz,image[offset:offset+filesz]))
    for address,size,_ in sorted(segments):
        low,high=address&~4095,(address+size+4095)&~4095
        if ranges and low<=ranges[-1][1]:ranges[-1]=(ranges[-1][0],max(high,ranges[-1][1]))
        else:ranges.append((low,high))
    for low,high in ranges:
        if high>low:machine.mem_map(low,high-low)
    for address,_,payload in segments:
        if payload:machine.mem_write(address,payload)
    stack,stop=0x50000000,0x70000000
    machine.mem_map(stack,1<<20);machine.mem_map(stop,4096)
    machine.reg_write(reg.UC_ARM64_REG_SP,stack+(1<<20)-4096)
    machine.reg_write(reg.UC_ARM64_REG_LR,stop)
    machine.emu_start(entry,stop,count=100000)
    assert machine.reg_read(reg.UC_ARM64_REG_PC)==stop,'instruction budget exhausted'
    return machine.reg_read(reg.UC_ARM64_REG_X0)&0xffffffff


def instruction(path,name,relative):
    symbols=subprocess.check_output(['llvm-nm','--defined-only',path],text=True)
    address=int(next(row.split()[0] for row in symbols.splitlines() if row.split()[-1]==name),16)+relative
    image=path.read_bytes();order='>' if image[5]==2 else '<'
    phoff=struct.unpack_from(order+'Q',image,32)[0];size,count=struct.unpack_from(order+'HH',image,54)
    for index in range(count):
        at=phoff+index*size
        if struct.unpack_from(order+'I',image,at)[0]!=1:continue
        offset,base,_,filesz=struct.unpack_from(order+'QQQQ',image,at+8)
        if base<=address and address+4<=base+filesz:
            return struct.unpack_from('<I',image,offset+address-base)[0]
    raise AssertionError('instruction is not file-backed')

for triple in ['aarch64-linux-gnu','aarch64_be-linux-gnu']:
 for cet in [False,True]:
  for errata in [False,True]:
   for call in [False,True]:
    with tempfile.TemporaryDirectory(prefix='bald-a64-tail-') as temp:
     d=Path(temp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
     def run(args,fresh=False):
      r=subprocess.run(args,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=90)
      assert r.returncode==0,r.stderr.decode();return r.stderr.decode()
     flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-e','_start','input.o']+(['-z','rewrite-endbr'] if cet else [])+(['--fix-cortex-a53-835769'] if errata else [])
     for step,(nops,hazard) in enumerate([(0,False),(1,True),(2,False),(0,True),(3,False),(3,False)]):
      prefix='bti c\n' if cet else ''
      body='stp x29,x30,[sp,#-16]!\nbl helper\nldp x29,x30,[sp],#16\nret\n' if call else 'mov w0,#1\nnop\nb helper\n'
      source='.section .text.start,"ax"\n.globl _start\n.type _start,%function\n_start: b edit\n.size _start,.-_start\n.section .text.helper,"ax"\n.globl helper\n.type helper,%function\nhelper:'+prefix+'mov w0,#7\nret\n.size helper,.-helper\n.section .text.edit,"ax"\n.globl edit\n.type edit,%function\nedit:'+prefix+body+f'.rept {nops}\nnop\n.endr\n'+('ldr x0,[x1]\nmadd x0,x2,x3,x4\n' if hazard else '')+'.size edit,.-edit\n'
      (d/'input.s').write_text(source);run(['clang','-target',triple,'-c','input.s','-o','input.o']);log=run([binary,*flags,'-o','out'])
      expected='null-link:' if step==5 else 'patch-link:'
      if step and not a.allow_fallback:assert expected in log,(triple,cet,errata,call,step,log)
      run([binary,*flags,'-o','scratch/fresh'],True)
      assert (d/'out').read_bytes()==(d/'scratch/fresh').read_bytes(),(triple,cet,errata,call,step,'fresh bytes differ')
      if errata and hazard:
       site=(4 if cet else 0)+(16 if call else 12)+nops*4+4
       assert instruction(d/'out','edit',site)&0xfc000000==0x14000000,(triple,cet,call,step,'A53 repair not exercised')
      assert execute(d/'out')==7,(triple,cet,errata,call,step,'runtime differs')
      assert 'null-link:' in run([binary,*flags,'-o','out']),(triple,cet,errata,call,step,'null declined')
      rows.append(dict(triple=triple,cet=cet,errata=errata,call=call,hazard=hazard,step=step,phase='cold' if not step else expected,native=not step or expected in log,bytes_equal=True,runtime=7,log=log))
if a.allow_fallback:assert any(not row['native'] for row in rows),'baseline did not reproduce a native capability gap'
if a.output:a.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all{len(rows)} branch-tail growth/shrink/null/fresh/runtime generations passed; fallbacks={sum(not r["native"] for r in rows)}')
