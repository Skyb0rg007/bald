"""Read-only verification of59 originals with one explicit LLD reference-oracle correction."""
import hashlib,json,re,subprocess
from pathlib import Path

BASE='122028b7de7abb9bb09ce0222cadffd3afc1dafb'
PATH='crates/bald/tests/audit44_coffharness.rs'
METHOD='lld_link_lto_selectany_data_yields_to_a_native_definition'
OLD='                assert_eq!(*reference, Some(101), "{lto}, {order}: LLD binds s to the native definition");'
NEW='                assert_eq!(*reference, Some(if order == "native first" { 101 } else { 102 }), "{lto}, {order}: LLD keeps the first COMDAT for s");'
PRODUCT='                assert_eq!(actual, reference, "{lto}, {order}: bald binds s to the native definition");'
def sha(path):return hashlib.file_digest(Path(path).open('rb'),'sha256').hexdigest()
def read(path):return json.loads(Path(path).read_text())
def reference_contract(records,manifest):
    exception=manifest['reference_oracle_exception'];path=records/exception['declaration'];assert sha(path)==exception['declaration_sha256'];d=read(path)
    assert d['canonical_path']==PATH and d['method']==METHOD and d['baseline_source']==BASE
    assert d['original_assertion']==OLD and d['adapted_assertion']==NEW and d['product_assertion']==PRODUCT
    original=(records/exception['original_source']).read_bytes();adapted=(records/exception['adapted_source']).read_bytes()
    assert hashlib.sha256(original).hexdigest()==d['original_sha256'] and hashlib.sha256(adapted).hexdigest()==d['adapted_sha256']
    assert original.count(OLD.encode())==1 and adapted==original.replace(OLD.encode(),NEW.encode(),1)
    assert original.count(PRODUCT.encode())==adapted.count(PRODUCT.encode())==1
    assert d['product_assertion_byte_identical'] and d['all_surrounding_bytes_identical'] and d['all_other_assertions_fixtures_flags_method_names_unchanged']
    assert subprocess.check_output(['git','show',BASE+':'+PATH],cwd='/workspace/bald')==original
    matrix_path=records/exception['reference_matrix'];assert sha(matrix_path)==exception['reference_matrix_sha256']==d['reference_report_sha256'];matrix=read(matrix_path)
    assert matrix['status']=='complete independent observations' and matrix['canonical_audit_modified'] is False
    assert matrix['all_input_tools_and_binary_identities_unchanged'] is True and re.match(r'LLD 23\.',matrix['reference_version'])
    assert sha(matrix['lld'])==matrix['lld_sha256']
    assert matrix['reference_native_first_exits']==[101]*4 and matrix['reference_bitcode_first_exits']==[102]*4
    expected={(major,lto,order) for major in [18,19] for lto in ['thin','full'] for order in ['native-first','bitcode-first']}
    assert len(matrix['matrix'])==8 and {(x['compiler_major'],x['lto'],x['input_order']) for x in matrix['matrix']}==expected
    commands={x['label']:x for x in matrix['commands']};assert len(commands)==len(matrix['commands'])
    for command in matrix['commands']:
        for stream in ['stdout','stderr']:assert sha(command[stream])==command[stream+'_sha256']
    for tool,digest in matrix['compiler_tools'].items():assert sha(tool)==digest
    references=[]
    for row in matrix['matrix']:
        major,lto,order=row['compiler_major'],row['lto'],row['input_order'];label=f'llvm{major}-{lto}-{order}-reference';expected_exit=101 if order=='native-first' else 102
        link=commands[label+'-link'];wine=commands[label+'-wine'];directory=Path(link['cwd']);assert directory==Path(wine['cwd'])
        assert Path(link['command'][0]).resolve(strict=True)==Path(matrix['lld']).resolve(strict=True)
        assert link['returncode']==0 and wine['returncode']==expected_exit
        assert row['outcomes']['reference']['link_returncode']==0 and row['outcomes']['reference']['wine_exit']==expected_exit
        assert link['command'][1:5]==['/nologo','/nodefaultlib','/subsystem:console','/entry:mainCRTStartup']
        image=Path(link['command'][5].removeprefix('/out:'));assert link['command'][5].startswith('/out:') and Path(wine['command'][1])==image
        assert sha(image)==row['outcomes']['reference']['image_sha256']
        assert link['command'][6:]==row['input_files'] and all(sha(directory/name)==digest for name,digest in row['input_sha256'].items())
        assert row['input_files']==['main.obj',*(['native.obj',f'selectany-{lto}.obj'] if order=='native-first' else [f'selectany-{lto}.obj','native.obj']),'kernel32.lib']
        assert (directory/'main.c').read_text()=='extern int s[];\n__declspec(dllimport) void __stdcall ExitProcess(unsigned);\nvoid mainCRTStartup(void) { ExitProcess(s[0]); }\n'
        assert (directory/'kernel32.def').read_text()=='LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n'
        assert sha(row['ir'])==row['ir_sha256']
        flag='-flto=thin' if lto=='thin' else '-flto';compile=commands[f'llvm{major}-{lto}-bitcode'];clang=f'/workspace/.bald-tools/llvm/usr/lib/llvm-{major}/bin/clang'
        assert compile['command']==[clang,'--target=x86_64-pc-windows-msvc','-O1','-c','-ffunction-sections','-fdata-sections',flag,f'selectany-{lto}.c','-o',f'selectany-{lto}.obj'] and compile['returncode']==0
        assert (directory/'native.c').read_text()=='int s[1] = {101};\n'
        assert (directory/f'selectany-{lto}.c').read_text()=='__declspec(selectany) int s[1] = {102};\n'
        references.append(dict(compiler_major=major,lto=lto,input_order=order,reference_exit=expected_exit,reference_image_sha256=sha(image),link_stdout_sha256=link['stdout_sha256'],link_stderr_sha256=link['stderr_sha256'],wine_stdout_sha256=wine['stdout_sha256'],wine_stderr_sha256=wine['stderr_sha256']))
    return dict(status='verified exact reference-only correction',declaration_sha256=sha(path),original_source_sha256=d['original_sha256'],adapted_source_sha256=d['adapted_sha256'],reference_matrix_sha256=sha(matrix_path),reference_cases=8,reference_outcomes=references,all_product_assertions_fixtures_flags_unchanged=True,sole_reference_assertion_and_its_diagnostic_changed=True,supporting_matrix_candidate_sha256=matrix['candidate_sha256'],supporting_matrix_candidate_matches_reference=matrix['candidate_matches_all_reference_cases'],boundary='This matrix proves the pinnedLLD23 reference contract. Its historical candidate outcomes are retained honestly and provide no final-candidate acceptance; current product assertions must pass in each actual205 run.')

def verify_canonical(records,artifacts=None,trees=None):
    records=Path(records);manifest=read(records/'canonical-harness-source-manifest.json');original=manifest['file_sha256'];current=manifest['current_file_sha256']
    assert len(original)==len(current)==59 and manifest['original_file_sha256']==original and set(current)==set(original)
    assert {name for name in original if original[name]!=current[name]}=={PATH}
    assert manifest['all_original_suite_source_bytes_unchanged'] is False and manifest['original_audit_assertions_fixtures_flags_unchanged'] is False
    assert manifest['original_source_bytes_preserved_and_verified'] and manifest['original_product_assertions_fixtures_flags_unchanged']
    assert manifest['byte_identical_suite_count']==58 and manifest['reference_oracle_correction_count']==1
    proof=reference_contract(records,manifest)
    assert original[PATH]==proof['original_source_sha256'] and current[PATH]==proof['adapted_source_sha256']
    for name,digest in original.items():assert hashlib.sha256(subprocess.check_output(['git','show',BASE+':'+name],cwd='/workspace/bald')).hexdigest()==digest
    for tree in trees or [Path('/workspace/bald'),Path('/tmp/open46-debug-build')]:
        assert all(sha(Path(tree)/name)==digest for name,digest in current.items())
    if artifacts is None:artifacts=manifest['harnesses']
    if artifacts is not None:
        assert manifest['harnesses']==artifacts and len(artifacts)==59
        old={x['suite']:x for x in manifest['original_harnesses']};new={x['suite']:x for x in artifacts};assert len(old)==len(new)==59 and old.keys()==new.keys()
        for suite,item in new.items():
            if suite!='audit44_coffharness':assert item==old[suite]
        assert sha(old['audit44_coffharness']['executable'])==old['audit44_coffharness']['sha256'] and Path(old['audit44_coffharness']['executable']).stat().st_nlink==1
        item=new['audit44_coffharness'];assert item['compiled_source_sha256']==proof['adapted_source_sha256']
        assert item['reference_oracle_declaration_sha256']==proof['declaration_sha256']
        assert item['sha256']!=old['audit44_coffharness']['sha256'] and sha(item['executable'])==item['sha256']
        binding=item['reference_oracle_build_receipt'];assert sha(binding['path'])==binding['sha256'];built=read(binding['path'])
        assert built['status']=='ready' and built['canonical_path']==PATH and built['method']==METHOD
        assert built['compiled_source_sha256']==proof['adapted_source_sha256'] and built['original_source_sha256']==proof['original_source_sha256']
        assert built['reference_oracle_declaration_sha256']==proof['declaration_sha256']
        assert built['private_executable']==item['executable'] and built['private_executable_sha256']==item['sha256'] and built['private_link_count']==1
        assert built['build_finished'] and built['all_firstparty_source_prefixes_verified'] and sha(built['build_jsonl'])==built['build_jsonl_sha256']
        assert built['compiler_artifact']['target']['src_path']=='/tmp/open46-debug-build/'+PATH
        proof['corrected_harness_binding']=dict(receipt_path=binding['path'],receipt_sha256=binding['sha256'],private_executable=item['executable'],private_executable_sha256=item['sha256'],original_private_harness_preserved=True)
    return manifest,dict(original_source_bytes_preserved_and_verified=True,original_product_assertions_fixtures_flags_unchanged=True,all_original_suite_source_bytes_unchanged=False,byte_identical_suite_count=58,reference_oracle_correction_count=1,original_suite_count=59,reference_oracle_exception=proof)
