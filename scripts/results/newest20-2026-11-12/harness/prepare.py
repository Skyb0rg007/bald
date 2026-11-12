#!/usr/bin/env python3
"""Copy canonical regression suites, changing only installation paths."""
import argparse,hashlib,json,pathlib,subprocess
parser=argparse.ArgumentParser()
parser.add_argument('--root',type=pathlib.Path,default=pathlib.Path(subprocess.check_output(['git','rev-parse','--show-toplevel'],text=True).strip()))
parser.add_argument('--sdk',type=pathlib.Path,default=pathlib.Path('/workspace/.bald-tools/newest20-sdk'))
args=parser.parse_args()
root=args.root.resolve()
here=pathlib.Path(__file__).resolve().parent
source='2e24b60d549a0c35e23a04d3e4854d1c3d60dc44'
selection='c3267934ebb552783e465c126bcf24c800e3e1f4'
sdk=args.sdk.resolve()
suites=['audit34_pegnu','audit46_scriptharness','audit46_gnupeharness','audit46_relocharness','audit46_relocatableharness','audit45_coffharness','audit45_wasmharness','audit47_gnupedelay','audit47_gnupeharness','audit42_script']
paths={
 '/opt/bald-test/binutils-2.44/bin/ld':'/usr/bin/ld',
 '/usr/bin/powerpc64le-linux-gnu-ld.bfd':str(sdk/'usr/bin/powerpc64le-linux-gnu-ld.bfd'),
}
for triple in ['aarch64-linux-gnu','riscv64-linux-gnu','x86_64-w64-mingw32']:
 paths[f'/opt/bald-test/binutils-2.44-{triple}/bin/{triple}-ld']=str(sdk/f'usr/bin/{triple}-ld')
for triple in ['aarch64-linux-gnu','riscv64-linux-gnu','powerpc64le-linux-gnu']:
 paths['/usr/'+triple]=str(sdk/'usr'/triple)
(here/'tests').mkdir(exist_ok=True)
(here/'canonical').mkdir(exist_ok=True)
manifest={'source_commit':source,'selection_commit':selection,'changes':'Only quoted installation path literals; all assertions, flags, test methods and data preserved.','suites':[]}
sha=lambda b:hashlib.sha256(b).hexdigest()
for suite in suites:
 relative=f'crates/bald/tests/{suite}.rs'
 suite_source='93bfe3cfde' if suite=='audit47_gnupeharness' else source
 original=subprocess.check_output(['git','show',suite_source+':'+relative],cwd=root)
 if suite!='audit47_gnupeharness':
  selected_original=subprocess.check_output(['git','show',selection+':'+relative],cwd=root)
  assert original == selected_original, f'{relative}: fixture changed since selection; explicit maintenance declaration required'
 adapted=original
 edits=[]
 for old,new in paths.items():
  before=('"'+old+'"').encode();after=('"'+new+'"').encode()
  count=adapted.count(before)
  if count:
   adapted=adapted.replace(before,after)
   edits.append({'old':old,'new':new,'occurrences':count})
 (here/'canonical'/f'{suite}.rs').write_bytes(original)
 (here/'tests'/f'{suite}.rs').write_bytes(adapted)
 manifest['suites'].append({'suite':suite,'source_path':relative,'source_commit':suite_source,'scope':'later-preservation' if suite=='audit47_gnupeharness' else 'expanded-preservation' if suite=='audit42_script' else 'original-suites','canonical_sha256':sha(original),'adapted_sha256':sha(adapted),'path_adapters':edits})
(here/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
lines=['[package]','name = "newest20-regression-runner"','version = "0.0.0"','edition = "2024"','','[dependencies]']
for dep in ['bald-test-support-base','bald-test-support-lld','bald-test-support-pe']:
 lines.append(f'{dep} = {{ path = "{root}/crates/{dep}" }}')
lines.append('tempfile = "3"')
# This generated package lives below the repository workspace but owns its lock.
lines.extend(['', '[workspace]', 'resolver = "3"'])
(here/'Cargo.toml').write_text('\n'.join(lines)+'\n')
print(json.dumps({'suites':len(suites),'adapter_counts':{x['suite']:len(x['path_adapters']) for x in manifest['suites']}}))
