#!/usr/bin/env python3
"""F320 exact section identities with real cross-output relocations."""
import argparse
import gzip
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile
from correctness_section_support import digest, facts, write_report, tool_records, valid_loads, execute_consumer


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald',type=Path,required=True);ap.add_argument('--lld',type=Path,required=True)
    ap.add_argument('--qemu-i386', type=Path)
    ap.add_argument('--source',required=True);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--bits',nargs='+',type=int,default=[32,64]);ap.add_argument('--routes',nargs='+',default=['direct','include','positional'])
    ap.add_argument('--retained',action='store_true');ap.add_argument('--partial',action='store_true')
    a=ap.parse_args();rows=[]
    with tempfile.TemporaryDirectory(prefix='bald-nocross-tokens-') as directory:
        work=Path(directory);refs={'gnu':Path('/usr/bin/ld'),'lld':a.lld.absolute()};links={}
        for mode,name in [('gnu','ld'),('lld','ld.lld')]:links[mode]=work/name;links[mode].symlink_to(a.bald.resolve())
        def run(argv,cache='off'):
            argv=list(map(str,argv));r=subprocess.run(argv,cwd=work,capture_output=True,timeout=60,env={**os.environ,'BALD_CACHE':cache})
            return dict(command=argv,status=r.returncode,stdout=r.stdout.decode(errors='backslashreplace'),stderr=r.stderr.decode(errors='backslashreplace'))
        for bits in a.bits:
            code='mov $60,%eax;mov $7,%edi;syscall' if bits==64 else 'mov $1,%eax;mov $7,%ebx;int $0x80'
            assembly='.global _start\n.text\n_start: call target;'+code+'\n.section .target,"ax"\n.globl target\ntarget:ret\n'
            (work/'entry.s').write_text(assembly);built=run(['clang','-m'+str(bits),'-c','entry.s','-o','entry.o']);assert built['status']==0,built
            for caller,callee in [('.text','.other'),('.code,.unused','.other'),('.text','.data,.tail'),('.code,.unused','.data,.tail')]:
                for command in ['NOCROSSREFS','NOCROSSREFS_TO']:
                    first,second=(callee,caller) if command.endswith('_TO') else (caller,callee)
                    lists=[first+' '+second, first+','+second,first+', '+second,first+' , '+second,'"'+first+'" "'+second+'"',','+first+' '+second,', '+first+' '+second,first+' , , '+second,first+' '+second+',',first+' '+second+' ,','.missing .unrelated','']
                    for names in lists:
                        restriction=command+'('+names+')'
                        layout='SECTIONS { . = '+('0' if a.partial else '0x400000')+'; "'+caller+'" : { *(.text) } "'+callee+'" '+('0' if a.partial else '0x402000')+' : { *(.target) } /DISCARD/ : { *(.data .bss) } }'
                        script='ENTRY(_start) '+restriction+' '+layout
                        (work/'fragment.ld').write_text(script)
                        for route in a.routes:
                            (work/'layout.ld').write_text('INCLUDE fragment.ld\n' if route=='include' else script)
                            common=['-m','elf_i386' if bits==32 else 'elf_x86_64']+(['-r'] if a.partial else [])
                            common+=['layout.ld'] if route=='positional' else ['-T','layout.ld'];common+=['entry.o','-o']
                            for mode,ref in refs.items():
                                row=dict(bits=bits,partial=a.partial,route=route,mode=mode,caller=caller,callee=callee,restriction=restriction,script=script,assembly=assembly)
                                valid={}
                                for label,exe in [('reference',ref),('candidate',links[mode])]:
                                    out=work/label;out.unlink(missing_ok=True);result=run([exe,*(['--no-fork','--threads=1'] if label=='candidate' else []),*(['--incremental'] if label=='candidate' and a.retained and not a.partial else []),*common,out]);valid[label]=result['status']==0
                                    assert out.exists()==valid[label],(row,result)
                                    if valid[label]:
                                        result['sha256']=digest(out);result['facts']=facts(out);valid_loads(result['facts'])
                                        if not a.partial:
                                            result['native']=execute_consumer(out, bits, a.qemu_i386, run);assert result['native']['status']==7,(row,result)
                                    else:assert result['stderr'],(row,result)
                                    row[label]=result
                                row['matches']=valid['reference']==valid['candidate']
                                if all(valid.values()):
                                    # Symbol section names are decoded independently; numeric indices
                                    # may differ because the tools emit different metadata sections.
                                    for label in ['reference','candidate']:
                                        image=row[label]['facts'];sym=image['symbols'].get('target');assert sym is not None,row
                                        row[label]['target_value']=sym['value']
                                    assert row['reference']['target_value']==row['candidate']['target_value'],row
                                if a.retained:
                                    fresh=(work/'candidate').read_bytes() if valid['candidate'] else None
                                    result=run([links[mode],'--no-fork','--threads=1',*(['--incremental'] if not a.partial else []),*common,'candidate'],str(work/'cache'))
                                    assert (result['status']==0)==valid['reference'],(row,result)
                                    if valid['reference']:
                                        assert fresh==(work/'candidate').read_bytes(),(row,result);result['fresh_identical']=True
                                    else:assert not(work/'candidate').exists(),(row,result)
                                    row['retained']=result
                                rows.append(row)
    mismatches=[{k:r[k] for k in ['bits','route','mode','caller','callee','restriction']} for r in rows if not r['matches']]
    report=dict(source=a.source,candidate_sha256=digest(a.bald),references=tool_records(refs, a.qemu_i386),pairs=len(rows),mismatches=mismatches,rows=rows)
    write_report(a.output, report)
    print(dict(pairs=len(rows),mismatches=len(mismatches)));assert not mismatches,mismatches[:20]


if __name__=='__main__':main()
