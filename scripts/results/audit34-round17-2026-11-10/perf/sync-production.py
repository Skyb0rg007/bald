from pathlib import Path
import hashlib,json,os,stat,subprocess
main=Path('/workspace/bald');tree=Path('/workspace/scratch/perf-baseline');out=Path('/workspace/scratch/perf-round17')
def production(name):
 if name in ('Cargo.toml','Cargo.lock','rust-toolchain.toml','rust-toolchain','build.rs','.cargo/config.toml','.cargo/config'):return True
 parts=name.split('/')
 return len(parts)>2 and parts[0]=='crates' and parts[2] not in ('tests','benches','examples','fuzz')
def names(root):
 raw=subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard','-z'],cwd=root)
 return sorted({p.decode() for p in raw.split(b'\0') if p and production(p.decode()) and (root/p.decode()).exists()})
def facts(root):
 result={}
 for name in names(root):
  path=root/name
  if path.is_symlink():value='L:'+os.readlink(path)
  else:
   with path.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
   value=('X:' if path.stat().st_mode&0o111 else 'F:')+digest
  result[name]=value
 return result
def digest(manifest):return hashlib.sha256(''.join(name+'\0'+value+'\0' for name,value in sorted(manifest.items())).encode()).hexdigest()
source=facts(main);before=facts(tree);updated=[];removed=[]
for name in sorted(before.keys()-source.keys()):(tree/name).unlink();removed.append(name)
for name in source:
 if before.get(name)==source[name]:continue
 src=main/name;dest=tree/name;dest.parent.mkdir(parents=True,exist_ok=True)
 if dest.is_symlink():dest.unlink()
 if src.is_symlink():
  if dest.exists():dest.unlink()
  dest.symlink_to(os.readlink(src))
 else:
  dest.write_bytes(src.read_bytes());dest.chmod(stat.S_IMODE(src.stat().st_mode))
 updated.append(name)
assert facts(tree)==source,'copied tree mismatch'
assert facts(main)==source,'main production changed during sync'
meta={'baseline':'bb60f0066a010b41c580e41d927c3290b6589107','main_head_when_synced':subprocess.check_output(['git','rev-parse','HEAD'],cwd=main).decode().strip(),'production_file_count':len(source),'production_manifest_sha256':digest(source),'production_file_manifest':source,'copied_paths':updated,'removed_paths':removed,'scope':'root build/toolchain manifests plus all first-party crate files except tests/benches/examples/fuzz; exact content, symlink and executable-bit identity'}
(out/'final-production-identity.json').write_text(json.dumps(meta,indent=2)+'\n')
print(json.dumps({k:v for k,v in meta.items() if k!='production_file_manifest'},indent=2))
