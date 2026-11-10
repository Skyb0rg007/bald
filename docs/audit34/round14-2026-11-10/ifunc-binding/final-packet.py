from pathlib import Path
import subprocess,os,sys,json,hashlib
helper=Path(__file__).resolve().parent;candidate=Path(sys.argv[1]).resolve();root=Path(sys.argv[2]).resolve();root.mkdir(exist_ok=False);before=hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest();wrapper=helper.parent/'bounded-run.py';loader='/workspace/tooling/round14-ppc32-runtime/usr/powerpc-linux-gnu/lib/ld.so.1'
jobs=[('ppc-models','ppc-models.py',None,[]),('ppc-wire','ppc-model-wire.py',None,[]),('ppc-packed','ppc-packed.py',None,[]),('ppc-runtime','ppc-runtime.py',None,[loader]),('ppc-alias-small','ppc-alias.py','-fpic',[]),('ppc-alias-large','ppc-alias.py','-fPIC',[]),('ppc-dependency-small','ppc-dependency.py','-fpic',[]),('ppc-dependency-large','ppc-dependency.py','-fPIC',[]),('reference','reference-proof.py',None,[]),('alias','alias-proof.py',None,[]),('dependency','dependency-proof.py',None,[]),('gdop','gdop-proof.py',None,[])]
invocations=[]
for label,script,model,extra in jobs:
 args=['python3',str(wrapper),'python3',str(helper/script)]+([str(root/'ppc-models')]if label=='ppc-wire'else[str(candidate),str(root/label),*extra]);env=dict(os.environ,RAYON_NUM_THREADS='1',RUST_TEST_THREADS='1');
 if model:env['PPC_PIC_MODEL']=model
 invocations.append(dict(label=label,argv=args,PPC_PIC_MODEL=model));print('RUN',label,flush=True)
 with (root/(label+'.log')).open('w')as log:subprocess.run(args,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
subprocess.run(['python3',str(helper/'check-final.py'),str(root)],check=True)
assert hashlib.file_digest(candidate.open('rb'),'sha256').hexdigest()==before
(root/'invocations.json').write_text(json.dumps(dict(candidate=str(candidate),candidate_sha256=before,jobs=invocations),indent=2)+'\n')
