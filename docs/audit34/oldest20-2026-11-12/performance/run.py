#!/usr/bin/env python3
"""Small Callgrind development diagnostic, not the canonical scorecard.

Use under .bald-tools/oldest20-run after sourcing .bald-tools/env.sh.
Inputs are compiled separately by prepare.py; no compiler is timed.
"""
import argparse,hashlib,json,math,os,pathlib,re,shutil,struct,subprocess,time
ROOT=pathlib.Path(__file__).resolve().parent
manifest=json.loads((ROOT/'corpus.json').read_text()); WD=pathlib.Path(manifest['root'])
ENV=dict(os.environ)
for name in tuple(ENV):
 if re.match(r'^(BALD_|WILD_|RELD_|RAYON_|OMP_|GOMP_|MALLOC_|MIMALLOC_|JEMALLOC_|KMP_|MOLD_|DYLD_|Malloc)',name): ENV.pop(name)
for name in ('LD_PRELOAD','GLIBC_TUNABLES','LD_BIND_NOW','RUST_BACKTRACE','RUST_LIB_BACKTRACE'): ENV.pop(name,None)
ENV.update(RAYON_NUM_THREADS='1',BALD_CACHE='0',LANG='C',LC_ALL='C',TZ='UTC')
def run(args,**kw):
 p=subprocess.run(list(map(str,args)),cwd=WD,env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw)
 return p
def ok(args):
 p=run(args)
 if p.returncode: raise RuntimeError(f'{args}: rc{p.returncode}\n{p.stderr.decode(errors="replace")}')
 return p.stdout

def sha(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
def pe_sections(data):
 pe=struct.unpack_from('<I',data,0x3c)[0]; n=struct.unpack_from('<H',data,pe+6)[0]; opt=struct.unpack_from('<H',data,pe+20)[0];table=pe+24+opt
 return {data[table+40*i:table+40*i+8].rstrip(b'\0').decode():table+40*i for i in range(n)}
def pe_checksum(data):
 at=struct.unpack_from('<I',data,0x3c)[0]+24+64;total=0
 for pos in range(0,len(data),2):
  if at<=pos<at+4:continue
  total+=int.from_bytes(data[pos:pos+2],'little');total=(total&65535)+(total>>16)
 return ((total&65535)+(total>>16))+len(data)
def canonical_bytes(row,data):
 if row['name']=='gnu-pe-import':
  data=bytearray(data);off=pe_sections(data)['.idata']+36;flags=struct.unpack_from('<I',data,off)[0]
  checksum_at=struct.unpack_from('<I',data,0x3c)[0]+24+64
  if struct.unpack_from('<I',data,checksum_at)[0]!=pe_checksum(data):raise RuntimeError('invalid PE checksum')
  if flags not in (0xc0000000,0x40000040):raise RuntimeError(f'unexpected GNU .idata flags: {flags:#x}')
  # GNU 2.44 independently emits 0x40000040. Canonicalizing only that
  # audited header requires updating its independently verified checksum.
  struct.pack_into('<I',data,off,0x40000040);struct.pack_into('<I',data,checksum_at,pe_checksum(data))
 return bytes(data)
def verify(row,out,side):
 data=out.read_bytes()
 if row['check']=='partial':
  symbols=ok(['nm','-g','--defined-only','--format=posix',out]).decode().splitlines()
  identity=sorted((line.split()[0],line.split()[1],line.split()[-1]) for line in symbols)
  final=WD/'verify-final';ok(['/opt/bald-test/binutils-2.44/bin/ld','-e','_start','start.o',out,'-o',final]);p=run([final])
  if p.returncode!=77: raise RuntimeError(f'{row["name"]} final return {p.returncode}, expected77')
  return {'sha256':hashlib.sha256(data).hexdigest(),'semantic_hash':hashlib.sha256(json.dumps(identity).encode()).hexdigest(),'bytes':len(data),'runtime_exit':77}
 if row['check']=='pe':
  imports=ok(['llvm-readobj','--coff-imports',out]).decode()
  expected_dll='perf.dll' if row['name']=='gnu-pe-import' else 'perf-msvc.dll'
  if f'Name: {expected_dll}' not in imports or 'Symbol: ext ' not in imports:
   raise RuntimeError(f'{row["name"]}: required ext import missing: {imports}')
  sections=pe_sections(data)
  if '.idata' in sections and row['name']=='gnu-pe-import':
   flags=struct.unpack_from('<I',data,sections['.idata']+36)[0]
   if side=='cand' and flags!=0x40000040: raise RuntimeError('candidate GNU .idata differs from GNU 2.44')
  p=run(['wine',out])
 else: p=run([out])
 if p.returncode!=77: raise RuntimeError(f'{row["name"]} runtime return {p.returncode}, expected77; {p.stderr.decode(errors="replace")}')
 return {'sha256':hashlib.sha256(data).hexdigest(),'semantic_hash':hashlib.sha256(canonical_bytes(row,data)).hexdigest(),'bytes':len(data),'runtime_exit':77}

def stage(source,side):
 directory=ROOT/'bin'/side;directory.mkdir(parents=True,exist_ok=True);binary=directory/'bald'
 if binary.exists():binary.unlink()
 # Make an independent immutable copy: strip modifies hard-linked inodes.
 shutil.copy2(source,binary);binary.chmod(0o755)
 for flavor in {r['flavor'] for r in manifest['rows']}:
  alias=directory/flavor
  if alias.exists() or alias.is_symlink():alias.unlink()
  alias.symlink_to('bald')
 return directory

def inputs(): return {str(p.relative_to(WD)):sha(p) for p in WD.iterdir() if p.is_file() and p.name not in ('out.exe','verify-final')}
def compiler_processes():
 names=[]
 for p in pathlib.Path('/proc').glob('[0-9]*/comm'):
  try:
   name=p.read_text().strip()
   if (p.parent/'stat').read_text().split()[2]=='Z':continue
  except (OSError,PermissionError):continue
  if re.match(r'^(rustc|cc1|cc1plus|clang(\+\+)?(-[0-9]+)?|gcc(-[0-9]+)?|g\+\+(-[0-9]+)?)$',name):names.append((p.parent.name,name))
 return names

def link(row,staged,label,instrumented):
 out=WD/'out.exe'
 if out.exists():out.unlink()
 binary=staged/row['flavor']; args=[binary,'--no-fork',*row['args']]
 args += [f'/out:{out}'] if row['flavor']=='lld-link' else ['-o',out]
 cg=ROOT/'counts'/f'{row["name"]}-{label}.cg';cg.parent.mkdir(exist_ok=True)
 if instrumented:
  busy=compiler_processes()
  if busy: raise RuntimeError(f'compiler interference; retry only after builds end: {busy}')
  args=['valgrind','--tool=callgrind','--fair-sched=yes',f'--callgrind-out-file={cg}',*args]
 p=run(args)
 (ROOT/'counts'/f'{row["name"]}-{label}.stderr').write_bytes(p.stderr)
 if p.returncode: raise RuntimeError(f'{row["name"]} link rc{p.returncode}: {p.stderr.decode(errors="replace")}')
 facts=verify(row,out,'cand' if label.startswith('cand') else 'base')
 if instrumented:
  text=cg.read_text(); match=re.search(r'^summary: (\d+)',text,re.M)
  if not match:raise RuntimeError(f'no Callgrind summary {cg}')
  facts['instructions']=int(match[1]); facts['callgrind_file']=str(cg)
 facts['argv']=list(map(str,args));return facts

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--baseline',required=True);ap.add_argument('--candidate');ap.add_argument('--check-only',action='store_true');ap.add_argument('--baseline-only',action='store_true');ap.add_argument('--rows');args=ap.parse_args()
 base=stage(pathlib.Path(args.baseline),'base');cand=stage(pathlib.Path(args.candidate),'cand') if args.candidate else None
 frozen={str(base/'bald'):sha(base/'bald'),args.baseline:sha(args.baseline)}
 if cand:frozen.update({str(cand/'bald'):sha(cand/'bald'),args.candidate:sha(args.candidate)})
 affinity=min(os.sched_getaffinity(0));os.sched_setaffinity(0,{affinity})
 selected=[r for r in manifest['rows'] if not args.rows or r['name'] in args.rows.split(',')]
 report={'complete':False,'staged_and_source_hashes':frozen,'cpu_affinity':affinity,'method':'Callgrind user-space instructions, one Rayon worker, no-fork, BALD_CACHE=0, warm inputs; development diagnostic only','baseline':{'path':args.baseline,'sha256':sha(args.baseline)},'candidate':{'path':args.candidate,'sha256':sha(args.candidate)} if args.candidate else None,'input_hashes':inputs(),'rows':{},'source_argv':vars(args),'filesystem':ok(['stat','-f','-c','%T',WD]).decode().strip(),'host':ok(['uname','-a']).decode().strip()}
 for row in selected:
  record={'definition':row,'samples':[]};report['rows'][row['name']]=record
  baseline=link(row,base,'base-check',False);record['baseline_check']=baseline
  if cand:
   candidate=link(row,cand,'cand-check',False);record['candidate_check']=candidate
   if baseline['semantic_hash']!=candidate['semantic_hash']: raise RuntimeError(f'{row["name"]}: unexpected semantic/normalized byte difference')
   if row['same_bytes'] and baseline['sha256']!=candidate['sha256']: raise RuntimeError(f'{row["name"]}: unexpected output-byte difference')
  print(row['name'],'functional OK',flush=True)
  if not args.check_only:
   # A single repeat detects unexpected scheduling/route instability. It is
   # not a qualification A/A campaign and is never enlarged to force a pass.
   a=link(row,base,'base-aa0',True);b=link(row,base,'base-aa1',True);record['aa']=[a,b];record['aa_relative_difference']=b['instructions']/a['instructions']-1
   if cand and not args.baseline_only:
    for roundno,order in enumerate([('base','cand'),('cand','base'),('base','cand')]):
     sample={}
     for side in order:sample[side]=link(row,base if side=='base' else cand,f'{side}-r{roundno}',True)
     sample['ratio']=sample['cand']['instructions']/sample['base']['instructions'];record['samples'].append(sample)
    record['geomean_ratio']=math.exp(sum(math.log(x['ratio']) for x in record['samples'])/3)
    record['above_1_5_percent']=record['geomean_ratio']>1.015
   print(row['name'],'A/A',record['aa_relative_difference'],'A/B',record.get('geomean_ratio'),flush=True)
  if any(sha(path)!=digest for path,digest in frozen.items()):raise RuntimeError('measured artifact changed during run')
  (ROOT/('checks.json' if args.check_only else 'results.json')).write_text(json.dumps(report,indent=2)+'\n')
 if inputs()!=report['input_hashes']: raise RuntimeError('prepared inputs changed during measurements')
 report['complete']=True
 (ROOT/('checks.json' if args.check_only else 'results.json')).write_text(json.dumps(report,indent=2)+'\n')
 print('DONE',flush=True)
if __name__=='__main__':main()
