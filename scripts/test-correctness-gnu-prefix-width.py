#!/usr/bin/env python3
import hashlib,json,os,runpy,subprocess,struct
from pathlib import Path
import argparse,gzip
p=argparse.ArgumentParser(description='Exact GNU prefix-symbol widths and independent final rebasing consumers.')
p.add_argument('--bald',type=Path)
p.add_argument('--baseline',type=Path)
p.add_argument('--source',default='reference-only')
p.add_argument('--qemu-i386',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
args=p.parse_args()
ROOT=args.out.resolve();ROOT.mkdir(parents=True,exist_ok=True)
REPO=Path(__file__).resolve().parents[1]
dec=runpy.run_path(str(REPO/'scripts/test-correctness-partial-orphan-counter.py'))['elf'];dec.__globals__['WANTED']=['base','span','dot_alias']
FIXTURES=[{'label': 'prefix-dot-symbol',
  'route': 'direct',
  'script': 'base = .; span = .; MEMORY { BASE : ORIGIN = 0x800000, LENGTH = 65536 FLASH : ORIGIN = (base), '
            'LENGTH = (span) RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 }  PHDRS { text PT_LOAD '
            'FLAGS(5); } ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } >RAM :text .query 0x401000 : '
            '{ QUAD(ORIGIN(FLASH)); QUAD(LENGTH(FLASH)); } >RAM :text /DISCARD/ : { *(.data .bss '
            '.note.GNU-stack) } }'},
 {'label': 'defined-prefix-dot',
  'route': 'direct',
  'script': 'base = .; MEMORY { BASE : ORIGIN = 0x800000, LENGTH = 65536 FLASH : ORIGIN = (DEFINED(base) ? '
            '0x800000 : 0x900000), LENGTH = (DEFINED(base) ? 256 : 128) RAM (rwx) : ORIGIN = 0x400000, '
            'LENGTH = 0x10000 }  PHDRS { text PT_LOAD FLAGS(5); } ENTRY(_start) SECTIONS { .text 0x400000 : '
            '{ *(.text) } >RAM :text .query 0x401000 : { QUAD(ORIGIN(FLASH)); QUAD(LENGTH(FLASH)); } >RAM '
            ':text /DISCARD/ : { *(.data .bss .note.GNU-stack) } }'},
 {'label': 'defined-alias-dot',
  'route': 'direct',
  'script': 'base = .; dot_alias = base; MEMORY { BASE : ORIGIN = 0x800000, LENGTH = 65536 FLASH : ORIGIN = '
            '(DEFINED(dot_alias) ? 0x800000 : dot_alias), LENGTH = (0 ? dot_alias : 256) RAM (rwx) : ORIGIN '
            '= 0x400000, LENGTH = 0x10000 }  PHDRS { text PT_LOAD FLAGS(5); } ENTRY(_start) SECTIONS { .text '
            '0x400000 : { *(.text) } >RAM :text .query 0x401000 : { QUAD(ORIGIN(FLASH)); '
            'QUAD(LENGTH(FLASH)); } >RAM :text /DISCARD/ : { *(.data .bss .note.GNU-stack) } }'},
 {'label': 'prefix-align-symbol',
  'route': 'include',
  'script': 'base = ALIGN(4096); span = ALIGN(4096) + 64; MEMORY { BASE : ORIGIN = 0x800000, LENGTH = 65536 '
            'FLASH : ORIGIN = (base), LENGTH = (span) RAM (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 }  '
            'PHDRS { text PT_LOAD FLAGS(5); } ENTRY(_start) SECTIONS { .text 0x400000 : { *(.text) } >RAM '
            ':text .query 0x401000 : { QUAD(ORIGIN(FLASH)); QUAD(LENGTH(FLASH)); } >RAM :text /DISCARD/ : { '
            '*(.data .bss .note.GNU-stack) } }'},
 {'label': 'defined-prefix-align',
  'route': 'include',
  'script': 'base = ALIGN(4096); dot_alias = base; MEMORY { BASE : ORIGIN = 0x800000, LENGTH = 65536 FLASH : '
            'ORIGIN = (DEFINED(base) ? 0x800000 : 0), LENGTH = (DEFINED(dot_alias) ? 256 : 0) RAM (rwx) : '
            'ORIGIN = 0x400000, LENGTH = 0x10000 }  PHDRS { text PT_LOAD FLAGS(5); } ENTRY(_start) SECTIONS '
            '{ .text 0x400000 : { *(.text) } >RAM :text .query 0x401000 : { QUAD(ORIGIN(FLASH)); '
            'QUAD(LENGTH(FLASH)); } >RAM :text /DISCARD/ : { *(.data .bss .note.GNU-stack) } }'}]
QEMU=str(args.qemu_i386.resolve())
tools={'reference':Path('/usr/bin/ld')}
artifacts={}
for arm,binary in [('baseline',args.baseline),('fresh',args.bald),('retained',args.bald),('retained-warm',args.bald)]:
 if binary is None:continue
 binary=binary.resolve();artifacts[arm]={'path':str(binary),'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
 if arm=='retained-warm':
  tools[arm]=tools['retained'];continue
 link=ROOT/arm/'ld';link.parent.mkdir(exist_ok=True);link.unlink(missing_ok=True);link.symlink_to(binary);tools[arm]=link

def run(cmd,w,cache="0"):
 r=subprocess.run(list(map(str,cmd)),cwd=w,capture_output=True,timeout=40,env={**os.environ,'BALD_CACHE':str(cache),'RAYON_NUM_THREADS':'1'})
 return dict(command=list(map(str,cmd)),status=r.returncode,stderr=r.stderr.decode(errors='replace'),stdout=r.stdout.decode(errors='replace'))

def consume(image,expected,bits,w):
 mask=(1<<bits)-1;code='.section .check,"ax"\n.globl verify\nverify:\n';values={}
 for name,symbol in expected['symbols'].items():
  value=(symbol['value']+(0 if symbol['section']=='ABS' else 0x500000))&mask;values[name]=value
  code+=(f'movabs ${name},%rax\nmovabs ${value},%rdx\ncmp %rdx,%rax\n' if bits==64 else f'mov ${name},%eax\ncmp ${value},%eax\n')+'jne bad\n'
 code+=('mov $7,%edi\nmov $60,%eax\nsyscall\nbad:mov $11,%edi\nmov $60,%eax\nsyscall\n' if bits==64 else 'mov $7,%ebx\nmov $1,%eax\nint $0x80\nbad:mov $11,%ebx\nmov $1,%eax\nint $0x80\n')+'.section .note.GNU-stack,"",@progbits\n'
 (w/'consumer.s').write_text(code)
 assembly=run(['as','--'+str(bits),'consumer.s','-o','consumer.o'],w);assert assembly['status']==0,assembly
 (w/'consumer.ld').write_text('ENTRY(verify) SECTIONS { .text 0x500000 : { *(.text) } .query 0x501000 : { *(.query) } .check 0x600000 : { *(.check) } }')
 result=run(['/usr/bin/ld','-m','elf_i386' if bits==32 else 'elf_x86_64','-T','consumer.ld',image,'consumer.o','-o',image.name+'.native'],w)
 result['expected_values']=values
 if result['status']==0:
  result['elf']=dec(w/(image.name+'.native'))
  result['execution']=run(([QEMU] if bits==32 else [])+[w/(image.name+'.native')],w)
 return result

rows=[]
for fixture in FIXTURES:
 for bits in [32,64]:
  label=fixture['label'];w=ROOT/(label+'-'+str(bits));w.mkdir(exist_ok=True)
  (w/'body.ld').write_text(fixture['script']);(w/'layout.ld').write_text('INCLUDE body.ld' if fixture['route']=='include' else fixture['script'])
  assembly='.globl _start\n.text\n_start:mov $7,%ebx;mov $1,%eax;int $0x80\n.section .note.GNU-stack,"",@progbits\n'
  (w/'input.s').write_text(assembly)
  assembled=run(['as','--'+str(bits),'input.s','-o','input.o'],w);assert assembled['status']==0,assembled
  row=dict(label=label,bits=bits,route=fixture['route'],script=fixture['script'],assembly=assembly,records={});rows.append(row)
  for arm,tool in tools.items():
   retained=arm.startswith('retained');image=w/(('retained' if retained else arm)+'.o')
   cache=w/'cache' if retained else '0'
   result=run([tool,*([] if arm=='reference' else ['--no-fork','--threads=1']),'-m','elf_i386' if bits==32 else 'elf_x86_64','-r','-T','layout.ld','input.o','-o',image],w,cache);row['records'][arm]=result
   if result['status']==0:
    result['elf']=dec(image);result['sha256']=hashlib.sha256(image.read_bytes()).hexdigest()
    query=w/(arm+'.query');r=run(['objcopy','-O','binary','--only-section=.query',image,query],w);assert r['status']==0,r
    raw=query.read_bytes();result['query_bytes']=raw.hex();result['query']=list(struct.unpack('<QQ',raw))
    result['consumer']=consume(image,row['records']['reference']['elf'],bits,w)
    if retained:
     cp=Path(cache);result['cache_bytes']=sum(f.stat().st_size for f in cp.rglob('*') if f.is_file()) if cp.is_dir() else cp.stat().st_size if cp.exists() else 0
  expected=row['records']['reference'];failures=[]
  for arm,result in row['records'].items():
   if arm=='baseline':continue
   if result['status']!=0:failures.append(arm+':producer');continue
   if result['elf']['symbols']!=expected['elf']['symbols']:failures.append(arm+':symbols')
   if result['query_bytes']!=expected['query_bytes']:failures.append(arm+':query')
   consumer=result['consumer']
   if consumer['status']!=0 or consumer.get('execution',{}).get('status')!=7:failures.append(arm+':consumer')
   if arm.startswith('retained') and not result.get('cache_bytes'):failures.append(arm+':cache')
  if args.bald and all(row['records'][arm]['status']==0 for arm in ['fresh','retained','retained-warm']):
   if len({row['records'][arm]['sha256'] for arm in ['fresh','retained','retained-warm']})!=1:failures.append('retained:bytes')
  row['failures']=failures
  print(label,bits,[(a,r['status'],r.get('consumer',{}).get('execution',{}).get('status')) for a,r in row['records'].items()],failures,flush=True)
report=dict(source=args.source,artifacts=artifacts,reference_sha256=hashlib.sha256(Path('/usr/bin/ld').read_bytes()).hexdigest(),qemu_sha256=hashlib.sha256(args.qemu_i386.read_bytes()).hexdigest(),runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),expected_cells=10,actual_cells=len(rows),rows=rows,failures=sum(bool(r['failures']) for r in rows))
with gzip.open(ROOT/'results.json.gz','wt') as output:json.dump(report,output,indent=2)
print({'cells':len(rows),'failures':report['failures']},flush=True)
raise SystemExit(bool(report['failures']))
