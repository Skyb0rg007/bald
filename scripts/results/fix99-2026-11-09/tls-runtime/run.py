import hashlib,json,os,pathlib,re,subprocess,sys
work=pathlib.Path(__file__).resolve().parent
binary=pathlib.Path(sys.argv[1]).resolve(strict=True)
sha=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
result={'binary':str(binary),'sha256':sha(binary),'cases':[]}
def checked(command,**kw):
 p=subprocess.run(list(map(str,command)),capture_output=True,text=True,timeout=120,**kw)
 if p.returncode:raise RuntimeError(f'{command}: {p.returncode}: {p.stdout}\n{p.stderr}')
 return p
checked(['cc', '-c', '-fPIC', work/'library.s', '-o', work/'library.o'])
checked(['cc', '-O2', '-Wl,--export-dynamic', work/'main.c', '-ldl', '-o', work/'main'])
for label,flavor,flags,lazy,cache in [
 ('gnu-default','ld',[],True,False),('gnu-ibt','ld',['-z','ibtplt'],True,False),
 ('gnu-relro','ld',['-z','relro'],True,False),('gnu-now','ld',['-z','now'],False,False),
 ('lld-eager','ld.lld',[],False,False),('gnu-cached','ld',[],True,True)]:
 directory=work/label;directory.mkdir(exist_ok=True)
 driver=directory/flavor;driver.unlink(missing_ok=True);driver.symlink_to(binary)
 image=directory/'out.so';env=dict(os.environ,BALD_CACHE=str(directory/('cache-'+result['sha256'][:12])) if cache else '0')
 prior=None
 for iteration in range(2 if cache else 1):
  linked=checked([driver,'--no-fork','--threads=1','-shared',*flags,work/'library.o','-o',image],env=env)
  ran=checked([work/'main',image]);assert ran.stdout.strip()=='51 87',ran.stdout
  dump=checked(['readelf','-dWr',image]).stdout
  if lazy:
   plt=next((section for section in dump.split('Relocation section') if '.rela.plt' in section),'')
   assert plt.count('R_X86_64_TLSDESC')==2,dump
   assert 'R_X86_64_IRELATIVE' in plt and 'R_X86_64_JUMP_SLOT' in plt,dump
   assert '(TLSDESC_PLT)' in dump and '(TLSDESC_GOT)' in dump,dump
  else: assert '(TLSDESC_PLT)' not in dump and '(TLSDESC_GOT)' not in dump,dump
  program=checked(['readelf','-lW',image]).stdout
  protected=None
  if lazy:
   slot=int(re.search(r'\(TLSDESC_GOT\)\s+(0x[0-9a-fA-F]+)',dump)[1],16)
   spans=[line.split() for line in program.splitlines() if line.strip().startswith('GNU_RELRO')]
   if spans:
    protected=any(int(row[2],16)<=slot and slot+8<=int(row[2],16)+int(row[5],16) for row in spans)
    assert protected,(label,slot,program)
  digest=sha(image)
  if prior is not None: assert prior==digest,'cold/warm image mismatch'
  prior=digest
  result['cases'].append({'case':label,'iteration':iteration,'runtime':ran.stdout.strip(),'lazy':lazy,'resolver_word_in_relro':protected,'image_sha256':digest,'dynamic_and_relocations':dump,'stderr':linked.stderr})
assert sha(binary)==result['sha256']
(work/'result.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'sha256':result['sha256'],'cases':[{'case':c['case'],'iteration':c['iteration'],'runtime':c['runtime'],'protected':c['resolver_word_in_relro']} for c in result['cases']]},indent=2))
