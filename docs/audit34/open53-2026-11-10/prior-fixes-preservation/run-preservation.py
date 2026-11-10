import os,json,pathlib,hashlib,subprocess,re,sys,time,signal,shutil,datetime
root=pathlib.Path('/workspace/bald');docs=root/'docs/audit34/open53-2026-11-10/prior-fixes-preservation';plan=json.loads((docs/'plan.json').read_text());receipt=json.load(open('/tmp/recent100-15e53-harness-receipt.json'));binary=pathlib.Path(sys.argv[1]).resolve();tag=sys.argv[2];out=pathlib.Path('/tmp/open53-prior-preservation-'+tag);out.mkdir(exist_ok=False)
def sha(p):
 with pathlib.Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert sha('/tmp/recent100-15e53-harness-receipt.json')==plan['historical_harness_receipt_sha256']
assert sha(plan['historical_plan_path'])==plan['historical_plan_sha256']
need={(r['package'],r['suite'])for r in plan['methods']};bin_dir=pathlib.Path('/tmp/open53-prior-harness-bin');bin_dir.mkdir(exist_ok=True);artifacts={};metadata=[]
for row in receipt['artifacts']:
 key=(row['package'],row['suite'])
 if key not in need:continue
 dest=bin_dir/(row['package']+'--'+row['suite'])
 if not dest.exists():
  assert sha(row['executable'])==row['sha256'];shutil.copy2(row['executable'],dest)
 assert sha(dest)==row['sha256']
 artifacts[key]=dest;metadata.append(dict(package=key[0],suite=key[1],executable=str(dest),sha256=sha(dest),historical_source=receipt['source']))
assert set(artifacts)==need
h=sha(binary);env=dict(os.environ,CARGO_BIN_EXE_bald=str(binary),BALD_REFERENCE_GNU_LD='/usr/bin/ld');rows=[]
for n,row in enumerate(plan['methods']):
 exe=artifacts[row['package'],row['suite']];cmd=[str(exe),row['method'],'--exact','--show-output','--test-threads=1'];start=time.monotonic();p=subprocess.Popen(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
 try:data,_=p.communicate(timeout=600);rc=p.returncode
 except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);data,_=p.communicate();rc=-999
 text=data.decode(errors='replace');log=out/f'{n:03d}-{row["suite"]}.log';log.write_text(text);skip=[l for l in text.splitlines()if re.search(r'\bskipping\b|^skip:',l,re.I)];counts=re.findall(r'test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored',text);status='failed'if rc else'blocked-skip'if skip else'passed'if counts==[('ok','1','0','0')]else'invalid-count';rows.append(dict(row,status=status,rc=rc,elapsed_seconds=time.monotonic()-start,command=cmd,log=str(log),log_sha256=sha(log),explicit_skip_notices=skip));(out/'cases.json').write_text(json.dumps(rows,indent=2)+'\n');print(n+1,row['suite'],row['method'],status,flush=True)
assert sha(binary)==h
assert all(sha(r['executable'])==r['sha256']for r in metadata)
summary=dict(purpose=plan['purpose'],recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),binary=str(binary),binary_sha256=h,binary_and_artifact_guards=True,historical_harness_source=receipt['source'],historical_harness_receipt_sha256=plan['historical_harness_receipt_sha256'],historical_plan_sha256=plan['historical_plan_sha256'],artifacts=metadata,cases=rows,counts={s:sum(r['status']==s for r in rows)for s in ['passed','failed','blocked-skip','invalid-count']},source_boundary='Immutable candidate binary is the execution authority. Historical test harnesses were built at the recorded prior source; this packet does not claim they were rebuilt from the current dirty merge tree, nor that that tree produced this binary.')
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary['counts']))
