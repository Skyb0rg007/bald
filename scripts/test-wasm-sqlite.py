#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Pinned SQLite application acceptance and optional isolated-link measurement."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import urllib.request
import zipfile

VERSION = '3500400'
SHA256 = '1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032'


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sdk',type=Path,required=True)
    p.add_argument('--linker',type=Path,required=True)
    p.add_argument('--directory',type=Path,required=True)
    p.add_argument('--mode',action='append',choices=['native','debug','full','thin'])
    p.add_argument('--instructions',type=Path)
    p.add_argument('--samples',type=int,default=5)
    a=p.parse_args()
    if a.samples < 1: p.error("--samples must be positive")
    d=a.directory.resolve();d.mkdir(parents=True,exist_ok=True)
    sdk=a.sdk.resolve();linker=a.linker.resolve()
    archive=d/'sqlite.zip'
    if not archive.exists():
        urllib.request.urlretrieve(f'https://sqlite.org/2025/sqlite-amalgamation-{VERSION}.zip',archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA256:
        raise RuntimeError('SQLite source checksum mismatch')
    source=d/('sqlite-amalgamation-'+VERSION)
    if not source.exists():
        with zipfile.ZipFile(archive) as z:z.extractall(d)
    driver=d/'query.c'
    driver.write_text(r'''
#include "sqlite3.h"
#include <stdio.h>
#include <stdlib.h>
static void exec(sqlite3 *db,const char *sql){
  char *error=0;
  if(sqlite3_exec(db,sql,0,0,&error)!=SQLITE_OK){fprintf(stderr,"%s\n",error);exit(1);}
}
int main(void){
  sqlite3 *db=0;sqlite3_stmt *stmt=0;
  if(sqlite3_open(":memory:",&db)!=SQLITE_OK)return 1;
  exec(db,"BEGIN; CREATE TABLE values_table(k INTEGER PRIMARY KEY, v TEXT);"
          "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10000) "
          "INSERT INTO values_table SELECT x,printf('value-%d',x) FROM n; COMMIT;");
  exec(db,"CREATE INDEX text_index ON values_table(v); BEGIN; DELETE FROM values_table; ROLLBACK;");
  const char *sql="SELECT count(*),sum(k),json_extract('{\"answer\":42}','$.answer') FROM values_table";
  if(sqlite3_prepare_v2(db,sql,-1,&stmt,0)!=SQLITE_OK)return 2;
  if(sqlite3_step(stmt)!=SQLITE_ROW || sqlite3_column_int(stmt,0)!=10000 ||
     sqlite3_column_int64(stmt,1)!=50005000 || sqlite3_column_int(stmt,2)!=42)return 3;
  sqlite3_finalize(stmt);sqlite3_close(db);puts("sqlite=ok");return 0;
}
''')
    node=next((sdk/'node').glob('*/bin/node'))
    env={**os.environ,'EMCC_CORES':'2','BINARYEN_CORES':'2','BALD_THREADS':'2','EMCC_SKIP_SANITY_CHECK':'1'}
    if a.instructions:
        a.instructions=a.instructions.resolve();a.instructions.parent.mkdir(parents=True,exist_ok=True)
        package=json.loads((linker.parent.parent/'package.json').read_text())
        a.instructions.write_text(json.dumps({'application':'SQLite 3.50.4','source_sha256':SHA256,
            'package_llvm_version':package['llvm_version'],'cpu_affinity':sorted(os.sched_getaffinity(0)),
            'runs':[]},indent=2)+'\n')
    records=[]
    for mode in a.mode or ['native','debug','full','thin']:
        flags=['-O2', '-DSQLITE_THREADSAFE=0','-DSQLITE_OMIT_LOAD_EXTENSION', '-I'+str(source), '-sENVIRONMENT=node','-sEXIT_RUNTIME=1', '-Wl,--stack-first']
        if mode=='debug':flags+=['-g']
        if mode in ('full','thin'):flags+=['-flto='+mode,'-Wl,--thinlto-jobs=2']
        tools=d/('tools-'+mode);tools.mkdir(exist_ok=True)
        selected=linker
        if a.instructions:
            report=json.loads(a.instructions.read_text());report['lto']=mode if mode in ('full','thin') else None
            a.instructions.write_text(json.dumps(report,indent=2)+'\n')
            selected=d/('measure-'+mode)
            selected.write_text('#!/bin/sh\nexec '+shlex.join([sys.executable,str(Path(__file__).with_name('wasm-emscripten-measure.py').resolve()),
                '--bald',str(linker),'--lld',str(sdk/'upstream/bin/wasm-ld'),'--report',str(a.instructions),'--samples',str(a.samples),'--'])+' "$@"\n')
            selected.chmod(0o755)
        for tool in (sdk/'upstream/bin').iterdir():
            dest=tools/tool.name
            if dest.is_symlink() or dest.is_file():dest.unlink()
            dest.symlink_to(selected if tool.name=='wasm-ld' else tool)
        output=d/(mode+'.js')
        command=[str(sdk/'upstream/emscripten/emcc'),str(source/'sqlite3.c'),str(driver),*flags,'-Wl,--threads=2','-o',str(output)]
        subprocess.run(command,check=True,env={**env,'EM_LLVM_ROOT':str(tools),'BALD_EMCC_CASE':'sqlite-'+mode})
        result=subprocess.check_output([str(node),str(output)],text=True)
        assert result.strip()=='sqlite=ok',result
        # Also run the SDK-linked application, through the same postprocessing.
        subprocess.run(command,check=True,env=env)
        reference=subprocess.check_output([str(node),str(output)],text=True)
        assert reference==result,(reference,result)
        records.append({'mode':mode,'result':result.strip(),'source_sha256':SHA256})
        (d/'acceptance.json').write_text(json.dumps(records,indent=2)+'\n')
        print('PASS: SQLite 3.50.4 '+mode+' bald and SDK',flush=True)

if __name__=='__main__':main()
