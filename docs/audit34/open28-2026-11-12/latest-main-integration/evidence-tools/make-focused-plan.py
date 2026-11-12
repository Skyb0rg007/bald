import collections, hashlib, json, pathlib, subprocess, os
root=pathlib.Path('/workspace/bald')
metadata_path=pathlib.Path(os.environ.get('OPEN28_FOCUSED_METADATA','/dev/shm/open28-full-metadata.json'))
m=json.loads(metadata_path.read_text())
base='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
ws=set(m['workspace_members'])
packages={p['name']:p for p in m['packages'] if p['id'] in ws}
assert all(pathlib.Path(p['manifest_path']).is_relative_to(root/'crates') for p in packages.values())
paths={str(pathlib.Path(p['manifest_path']).parent):n for n,p in packages.items()}
files=subprocess.check_output(['git','diff','--name-only',base,source],cwd=root,text=True).splitlines()
def production(f):
    parts=f.split('/')
    return (parts[0]=='crates' and len(parts)>2 and not any(x in {'tests','benches','examples'} for x in parts[2:]))
changed=sorted({f.split('/')[1] for f in files if production(f)})
reverse=collections.defaultdict(set); edges=[]
for name,p in sorted(packages.items()):
    for d in p['dependencies']:
        if d.get('path') in paths:
            dependency=paths[d['path']]
            reverse[dependency].add(name)
            edges.append(dict(dependent=name,dependency=dependency,kind=d['kind'] or 'normal',target=d.get('target'),optional=d['optional'],rename=d.get('rename')))
closure=set(changed); todo=list(changed)
while todo:
    for dependent in reverse[todo.pop()]-closure:
        closure.add(dependent); todo.append(dependent)
assert 'bald' in closure
assert {'bald-wasm','bald-pe-incr-model','bald-lto'} <= set(packages)
selected=sorted((closure-{'bald'})|{'bald-lto','bald-pe-incr-model'})
targets=[]; skipped=[]
for name in selected:
    for t in packages[name]['targets']:
        row=dict(package=name,package_manifest=str(pathlib.Path(packages[name]['manifest_path']).relative_to(root)),target_name=t['name'],kind=t['kind'],source_relative=str(pathlib.Path(t['src_path']).relative_to(root)),required_features=t.get('required-features',[]))
        if not t.get('test') or not(set(t['kind']) & {'lib','rlib','dylib','cdylib','staticlib','proc-macro','bin','test'}):
            skipped.append(row); continue
        row['selector']=(['--test',t['name']] if 'test' in t['kind'] else ['--bin',t['name']] if 'bin' in t['kind'] else ['--lib'])
        row['expected_test_name']='independent_plugin_abi_descriptors_and_failure_cleanup' if (name,t['name'])==('bald-lto','plugin') else None
        row['expected_passed_count']=1 if row['expected_test_name'] else None
        targets.append(row)
features=sorted({'bald-lto/lto','bald-wasm/lto'}|{r['package']+'/'+f for r in targets for f in r['required_features']})
base_command=['cargo','test','--locked','--profile','ci-test','--no-run','--message-format=json']
for name in selected:base_command+=['-p',name]
base_command+=['--features',','.join(features)]
phases=[];ordered=[]
for phase_name,selector,kinds in [('libraries',['--lib'],{'lib','rlib','dylib','cdylib','staticlib','proc-macro'}),('integrations',['--test','*'],{'test'}),('binaries',['--bins'],{'bin'})]:
    phase_targets=[t for t in targets if set(t['kind'])&kinds];start=len(ordered);ordered.extend(phase_targets)
    phases.append(dict(name=phase_name,selector=selector,target_indexes=list(range(start,len(ordered))),target_count=len(phase_targets),command=base_command[:6]+selector+base_command[6:],selected_package_count=len(selected),same_full_package_union=True,same_features=features))
assert len(ordered)==len(targets) and len({(t['package'],t['target_name'],tuple(t['kind'])) for t in ordered})==len(targets)
assert not [t for name in selected for t in packages[name]['targets'] if not t.get('test') and set(t['kind'])&{'lib','rlib','dylib','cdylib','staticlib','proc-macro','bin','test'}], 'Explicit union selectors would force a test=false target; review before any run'
targets=ordered
plan=dict(format='open28-focused-plan-v2-phased',status='prepared-only-no-cargo-or-tests-run',baseline=base,source=source,workspace_root=str(root),producer='/tmp/open46-debug-build',target_directory='/dev/shm/open31-integration-opt-target',profile='ci-test',metadata=dict(path=str(metadata_path),sha256=hashlib.sha256(metadata_path.read_bytes()).hexdigest()),changed_files=files,production_changed_packages=changed,first_party_definition='Allworkspace members whose manifests are beneath crates; no thirdparty registry/vendor packages.',dependency_edge_policy='All metadata path edges including normal/build/dev,target-specific,renamed,disabledoptional; not enabled resolve nodes only.',dependency_edges=edges,closure=sorted(closure),closure_package_count=len(closure),selected_packages=selected,selected_package_count=len(selected),test_target_count=len(targets),targets=targets,non_test_targets=skipped,features=features,compile_phases=phases,compile_phase_count=3,compile_policy='Eachphase keeps identical full selectedpackage union,features,profile. Compile/run/hash/delete exact phase test executables before next compile.',scope='Every library,binary and integration test target in full reverse dependency closure; independentABI andcustom28program explicitly added. Doctests,benches,examples excluded.',excluded_packages=[dict(package='bald',reason='CLI package covered by separate205method gate.')],extra_packages=[dict(package='bald-lto',reason='Featureenabled independentABI must pass exactly1 named test.'),dict(package='bald-pe-incr-model',reason='Asserted28case customallocation main is separate from libtest counts.')],counts=dict(production_changed=len(changed),closure_including_bald=len(closure),selected=len(selected),library_units=sum('lib'in r['kind'] for r in targets),binary_units=sum('bin'in r['kind'] for r in targets),integrations=sum('test'in r['kind'] for r in targets)),execution_contract='Root-only three actualCargo --no-run commands with separate JSON/build-finished records. Exact unique phase artifact coverage,source/protected/argv guards, mandatory phase executable disposal before next compile. No synthesized alltests command or fictitious aggregate build-finished.')
path=pathlib.Path(os.environ.get('OPEN28_FOCUSED_PLAN','/tmp/open28-focused-plan.json'));path.write_text(json.dumps(plan,indent=2)+'\n')
print(json.dumps(dict(path=str(path),counts=plan['counts'],features=features,targets=len(targets),phases=[dict(name=p['name'],targets=p['target_count'],selector=p['selector']) for p in phases],edge_count=len(edges))))
