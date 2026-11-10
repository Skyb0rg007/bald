from pathlib import Path
import hashlib,json,os,subprocess,sys
root=Path(__file__).resolve().parent
source=root/'lto.c'
lines=['__thread unsigned lto_tls = 7;\n']
for i in range(512):
 expression='x + lto_tls' if i==0 else f'x + {i}u'
 lines.append(f'__attribute__((used,noinline,visibility("default"))) unsigned lto_fn{i:03d}(unsigned x) {{ return {expression}; }}\n')
source.write_text(''.join(lines))
plugin=Path(os.environ.get('BALD_TEST_LLVM_GOLD','/workspace/.bald-tools/llvm/usr/lib/llvm-18/lib/LLVMgold.so')).resolve()
assert plugin.is_file()
command=['clang','-target','x86_64-linux-gnu','-O2','-flto','-fPIC','-c',str(source),'-o',str(root/'lto.o')]
subprocess.run(command,check=True)
subprocess.run(['/workspace/.bald-tools/llvm/usr/lib/llvm-18/bin/llvm-dis',str(root/'lto.o'),'-o',str(root/'lto.ll')],check=True)
text=(root/'lto.ll').read_text();import re
functions=re.findall(r'^define\b[^\n]*@(lto_fn\d+)\(',text,re.M)
assert set(functions)=={f'lto_fn{i:03d}'for i in range(512)} and len(functions)==512
assert re.search(r'^@lto_tls = .*thread_local.*global i32 7',text,re.M)
assert re.search(r'define\b[^\n]*@lto_fn000\([^\n]*\{\n(?:[^\n]*\n){0,10}?[^\n]*@lto_tls',text)
attributes={i:value for i,value in re.findall(r'^attributes #(\d+) = \{([^\n]*)\}',text,re.M)}
function_attributes=re.findall(r'^define[^\n]*@(lto_fn\d+)\([^\n]*#(\d+) \{',text,re.M)
assert len(function_attributes)==512 and all(re.search(r'\bnoinline\b',attributes[i])for _,i in function_attributes)
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
receipt={'status':'inputs prepared; no linker counters','purpose':'Neutral GNU LLVMgold cold link exercises prevailing-IR sparse TLS provenance facts for512 exported noinline definitions and one same-TU defined/used TLS object. This is not the failing LTO02 multipart fixture.','baseline_source':'5a14812f26e2a4d3d88320c5a63d2d3efbda37a4','baseline':'/tmp/open53-optimized-baseline-5a148-bald','baseline_sha256':'0980654e26e6936fddc89513826c619f62c0e62ddf97295404427a516f925343','head':None,'production_file_sha256':None,'inputs_sha256':{p.name:sha(p)for p in [source,root/'lto.o',root/'lto.ll']},'plugin':str(plugin),'plugin_sha256':sha(plugin),'compile_arguments':command,'clang_version':subprocess.check_output(['clang','--version'],text=True).splitlines()[0],'arguments':['--no-fork','--threads=1','-shared','-plugin',str(plugin),'-plugin-opt=jobs=1','-plugin-opt=O2',str(root/'lto.o'),'-o',str(root/'image.so')],'environment':{'BALD_CACHE':'0','RAYON_NUM_THREADS':'1','LANG':'C','LC_ALL':'C','TZ':'UTC'},'shape':{'exported_noinline_functions':512,'TLS_definitions':1,'TLS_used_same_TU':True,'bitcode_TUs':1,'plugin_jobs':1},'predeclared_qualification':{'pairs':3,'order':['AB','BA','AB'],'strict_instruction_budget_percent':1.0,'outputs':'exact bytes across all six outputs; exported function/TLS schema plus fresh-process runtime TLS read/write also required'},'IR_retention_proof':{'defined_function_count':len(functions),'names_exact':True,'TLS_initial_value':7,'TLS_def_and_use_in_same_module':True,'all512_definitions_have_noinline_attribute':True,'noinline_attribute_definition_present':bool(re.search(r'^attributes #\d+ = \{[^\n]*\bnoinline\b',text,re.M))}}
assert receipt['IR_retention_proof']['noinline_attribute_definition_present']
(root/'input-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('Prepared',len(functions),'defined noinline exported functions and one same-TU defined/used TLS object')
