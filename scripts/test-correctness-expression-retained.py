import os,pathlib,subprocess,json,hashlib,sys
binary=pathlib.Path(sys.argv[1]).resolve()
p=pathlib.Path(sys.argv[2]).resolve();p.mkdir(parents=True,exist_ok=True)
(p/'entry.s').write_text('.global _start\n.text\n_start: mov $60,%eax; mov $chosen,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n')
subprocess.run(['as',p/'entry.s','-o',p/'entry.o'],check=True)
rows=[]
for flavor in ['gnu','lld']:
 tool=p/('ld' if flavor=='gnu' else 'ld.lld');tool.unlink(missing_ok=True);tool.symlink_to(binary)
 for body in [False,True]:
  for family in ['quoted','assert']:
   image=p/f'{flavor}-{body}-{family}'; script=p/(image.name+'.ld'); cache=str(image)+'.cache'
   for edit in [19,23,19] if family=='quoted' else [1,0,1]:
    statement='chosen = "SIZEOF_HEADERS";' if family=='quoted' else f'ASSERT({edit}, unquoted)'
    text='"SIZEOF_HEADERS" = '+str(edit if family=='quoted' else 7)+'; '
    if family=='assert': text+='chosen = 7; '
    text+='SECTIONS { . = 0x400000; .text : { *(.text) '+(statement+';' if body else '')+' } '+('' if body else statement)+' }'
    script.write_text(text); old=image.read_bytes() if image.exists() else None
    cmd=[str(tool),'-T',str(script),str(p/'entry.o'),'-o',str(image)]
    run=subprocess.run(cmd,capture_output=True,env={**os.environ,'BALD_CACHE':cache})
    row={'flavor':flavor,'body':body,'family':family,'edit':edit,'script':text,'command':cmd,'status':run.returncode,'stderr':run.stderr.decode()}
    if family=='assert' and edit==0:
     assert run.returncode!=0,row
     assert not image.exists() or image.read_bytes()==old,row
    else:
     assert run.returncode==0,row
     status=subprocess.run([str(image)]).returncode; expected=edit if family=='quoted' else 7
     assert status==expected,row
     fresh=p/'fresh'; cmd[-1]=str(fresh)
     r=subprocess.run(cmd,capture_output=True,env={**os.environ,'BALD_CACHE':'0'});assert r.returncode==0,r.stderr
     assert image.read_bytes()==fresh.read_bytes(),row
     row['exit']=status;row['sha256']=hashlib.sha256(image.read_bytes()).hexdigest()
    rows.append(row)
(p/'results.json').write_text(json.dumps(rows,indent=2))
print(len(rows),'retained script edits pass')
