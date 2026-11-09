from pathlib import Path
import ast,json,hashlib,subprocess,copy,datetime
root=Path(__file__).resolve().parent;script=root/'measure.py';source=script.read_text();tree=ast.parse(source);wanted={'production_path','changed_production_paths','verify_snapshot'};nodes=[node for node in ast.walk(tree) if isinstance(node,ast.FunctionDef) and node.name in wanted];assert len(nodes)==3
receipt=json.loads((root/'candidate-build-receipt.json').read_text());digest=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();env=dict(Path=Path,subprocess=subprocess,hashlib=hashlib,receipt=copy.deepcopy(receipt),digest=digest);exec(compile(ast.Module(body=nodes,type_ignores=[]),str(script),'exec'),env);env['verify_snapshot']();results={};first=next(iter(receipt['production_file_sha256']))
def reject(name,mutate):
 original={k:env[k] for k in ('receipt','changed_production_paths','digest')};env['receipt']=copy.deepcopy(receipt);mutate()
 try:env['verify_snapshot']()
 except AssertionError as error:results[name]={'rejected':True,'reason':str(error)}
 else:raise AssertionError('guard failed to reject '+name)
 finally:env.update(original)
reject('omitted_receipt_path',lambda:env['receipt']['production_file_sha256'].pop(first))
reject('unexpected_receipt_path',lambda:env['receipt']['production_file_sha256'].update({'crates/fabricated/src/lib.rs':'0'*64}))
orig_changed=env['changed_production_paths']
def extra_path():
 def changed(t,commit=None):return orig_changed(t,commit) | ({'crates/fabricated/src/lib.rs'} if commit is None else set())
 env['changed_production_paths']=changed
reject('unexpected_working_tree_production_path',extra_path)
reject('working_tree_byte_digest_change',lambda:env.update(digest=lambda p:'0'*64 if str(p).endswith(first) else digest(p)))
report={'status':'passed','qualified_source_commit':receipt['qualified_source_commit'],'production_path_count':len(receipt['production_file_sha256']),'harness_sha256':digest(script),'method':'Execute the actual three source-guard AST functions read-only. Alter receipt or observations in memory; never change production files, HEAD or input bytes.','checks':results,'recorded_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()};(root/'source-guard-negative-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(report['qualified_source_commit'],report['production_path_count'],len(results),'negative guard checks passed')
