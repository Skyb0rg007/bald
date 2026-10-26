#!/usr/bin/env python3
"""Check native symbol relocations, hidden declarations and partial constants."""
import argparse, subprocess, struct, json, hashlib, runpy
from pathlib import Path
from reference_lld import reference_lld
decode = runpy.run_path(str(Path(__file__).with_name('discover-correctness-script-identities.py')))['decode']
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args()
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    binary=args.bald.resolve();records=[]
    for flavor,ref,name in [('gnu',Path('/usr/bin/ld'),'ld'),('lld',Path(reference_lld('ld.lld')),'ld.lld')]:
     candidate=out/name;candidate.unlink(missing_ok=True);candidate.symlink_to(binary)
     for suffix in [b'\xff',b'\xc3',b'ascii','é'.encode()]:
      raw=b'made_'+suffix;decoy=b'made_'+ '�'.encode();q=lambda n:b'"'+n+b'"'
      case=out/(flavor+'-'+suffix.hex());case.mkdir(exist_ok=True)
      asm=case/'input.s';obj=case/'input.o';script=case/'defs.ld'
      asm.write_bytes(b'.text\n.global _start\n_start:\nmov value(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nvalue: .long '+q(raw)+b'\n.global '+q(decoy)+b'\n.set '+q(decoy)+b',19\n')
      subprocess.run(['as','-o',obj,asm],check=True,capture_output=True)
      for kind in ['assignment','provide','hidden','partial-positional']:
       definition = (q(raw)+b'=17;' if kind in ['assignment','partial-positional'] else (b'PROVIDE_HIDDEN(' if kind=='provide' else b'HIDDEN(')+q(raw)+b'=17);')
       script.write_bytes(definition if kind=='partial-positional' else b'ENTRY(_start) '+definition+b' SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } }')
       for arm,linker in [('reference',ref),('candidate',candidate)]:
        image=case/(kind+'-'+arm);command=[linker,*(['-r',script] if kind=='partial-positional' else ['-T',script]),obj,'-o',image]
        r=subprocess.run(list(map(str,command)),capture_output=True)
        rec={'flavor':flavor,'suffix':suffix.hex(),'kind':kind,'arm':arm,'command':list(map(str,command)),'returncode':r.returncode,'stderr':r.stderr.decode(errors='replace'),'script_hex':script.read_bytes().hex(),'assembly_hex':asm.read_bytes().hex()}
        if r.returncode==0:
         _,syms=decode(image)
         rec['raw_symbol']=syms.get(raw.hex());rec['decoy_symbol']=syms.get(decoy.hex());rec['image_sha256']=hashlib.sha256(image.read_bytes()).hexdigest()
         if kind=='partial-positional':
          executable=case/(kind+'-'+arm+'-final');final_command=[str(linker),str(image),'-o',str(executable)];r=subprocess.run(final_command,capture_output=True)
          rec.update(final_command=final_command,final_returncode=r.returncode,final_stderr=r.stderr.decode(errors='replace'))
         else:executable=image
         if r.returncode==0:
          rec['native_exit']=subprocess.run([executable]).returncode
          rec['native_image_sha256']=hashlib.sha256(executable.read_bytes()).hexdigest()
         rec['okay']=rec['raw_symbol']['value']==17 and rec['decoy_symbol']['value']==19 and rec.get('native_exit')==17
        else:rec['okay']=False
        records.append(rec)
    (out/'results.json').write_text(json.dumps({'source_commit':args.source_commit,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'reproducer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'recorded_arms':len(records),'partial_relinks':sum(r['kind']=='partial-positional' for r in records),'cases':records},indent=2))
    print(len(records),'recorded arms,',sum(r['kind']=='partial-positional' for r in records),'partial relinks,',sum(not r['okay'] for r in records),'failures')
    for rec in records:
     if not rec['okay']:print(rec)

    if any(not record['okay'] for record in records):
     raise SystemExit(1)


if __name__ == "__main__":
    main()
