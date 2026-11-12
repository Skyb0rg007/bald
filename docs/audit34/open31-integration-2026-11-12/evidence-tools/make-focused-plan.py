import collections, hashlib, json, pathlib, subprocess, os
root=pathlib.Path('/workspace/bald')
metadata_path=pathlib.Path(os.environ.get('OPEN31_FOCUSED_METADATA','/dev/shm/open31-full-metadata.json'))
m=json.loads(metadata_path.read_text())
base='994a7c0c317fd0544a233468e21514c27c2b27c8'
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
selected=sorted((closure-{'bald'})|{'bald-lto'})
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
features=sorted({'bald-lto/lto'}|{r['package']+'/'+f for r in targets for f in r['required_features']})
command=['cargo','test','--locked','--profile','ci-test','--no-run','--tests','--message-format=json']
for name in selected: command+=['-p',name]
command+=['--features',','.join(features)]
plan=dict(format='open31-focused-plan-v1',status='prepared-only-no-cargo-or-tests-run',baseline=base,source=source,workspace_root=str(root),producer='/tmp/open46-debug-build',target_directory='/dev/shm/open31-integration-opt-target',profile='ci-test',metadata=dict(path=str(metadata_path),sha256=hashlib.sha256(metadata_path.read_bytes()).hexdigest()),changed_files=files,production_changed_packages=changed,first_party_definition='All workspace members whose manifests are beneath crates/; no third-party registry/vendor packages.',dependency_edge_policy='All metadata packages[].dependencies path edges, including normal/build/dev, target-specific, renamed and disabled optional dependencies; do not restrict to enabled resolve nodes.',dependency_edges=edges,closure=sorted(closure),closure_package_count=len(closure),selected_packages=selected,selected_package_count=len(selected),test_target_count=len(targets),targets=targets,non_test_targets=skipped,features=features,compile_command=command,scope='Unit library and binary harnesses plus every integration test target in full reverse dependency closure; enabled bald-lto/plugin independently added. Doctests, benches and examples are not unit/integration targets and are outside this focused phase.',excluded_packages=[dict(package='bald',reason='CLI test targets are separately covered by root canonical173-method gate; no bald CLI target compiled or executed in focused phase.')],extra_packages=[dict(package='bald-lto',reason='Feature-enabled independent plugin ABI regression must run exactly one named test.')],counts=dict(production_changed=len(changed),closure_including_bald=len(closure),selected=len(selected),library_units=sum('lib'in r['kind'] for r in targets),binary_units=sum('bin'in r['kind'] for r in targets),integrations=sum('test'in r['kind'] for r in targets)),execution_contract='Root-only invocation; one batched Cargo --no-run build, then exact emitted test executables serially. Require raw compile/test logs, successful build-finished, exact complete artifact set, source/input/protected-artifact guards, SHA/stat executable receipts, honest empty/ignored counts and plugin ABI named test passed=1.')
path=pathlib.Path(os.environ.get('OPEN31_FOCUSED_PLAN','/tmp/open31-focused-plan.json'));path.write_text(json.dumps(plan,indent=2)+'\n')
print(json.dumps({'path':str(path),'counts':plan['counts'],'features':features,'targets':len(targets),'edge_count':len(edges),'outside_test_changes':sorted({f.split('/')[1]for f in files if '/tests/'in f}-closure)}))
