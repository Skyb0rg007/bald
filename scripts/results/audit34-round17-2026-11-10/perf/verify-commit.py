from pathlib import Path
import hashlib,json,subprocess,sys,tarfile
p=Path('/workspace/scratch/perf-round17');main=Path('/workspace/bald');meta=json.loads((p/'final-production-identity.json').read_text());expected=meta['production_file_manifest']
commit=subprocess.check_output(['git','rev-parse',sys.argv[1]],cwd=main).decode().strip()
def production(name):
 if name in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','rust-toolchain','build.rs','.cargo/config.toml','.cargo/config'):return True
 parts=name.split('/')
 return len(parts)>2 and parts[0]=='crates' and parts[2] not in ('tests','benches','examples','fuzz')
roots=sorted(name for name in expected if not name.startswith('crates/'))
proc=subprocess.Popen(['git','archive',commit,'--','crates',*roots],cwd=main,stdout=subprocess.PIPE)
observed={}
with tarfile.open(fileobj=proc.stdout,mode='r|') as archive:
 for item in archive:
  if not production(item.name):continue
  if item.issym():observed[item.name]='L:'+item.linkname
  elif item.isfile():
   with archive.extractfile(item) as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
   observed[item.name]=('X:' if item.mode&0o111 else 'F:')+sha
assert proc.wait()==0
changed=sorted(k for k in expected.keys()|observed.keys() if expected.get(k)!=observed.get(k))
assert not changed,changed
meta['candidate_commit']=commit;meta['committed_production_manifest_verified']=True
(p/'final-production-identity.json').write_text(json.dumps(meta,indent=2)+'\n')
print('Verified complete production manifest against committed tree:',commit,len(observed),'files')
