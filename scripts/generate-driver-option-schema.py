#!/usr/bin/env python3
"""Extract prefix/arity facts from pinned LLVM Options.td, via llvm-tblgen.

Download the four files under lld/{ELF,MachO,COFF,MinGW}/Options.td at
LLVM revision 1b9c0d5ff9bbe7634aead059efe6b11a7eeba145 into --source-dir.
Only option spellings and arities are retained, without help text or code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--source-dir',type=Path,required=True)
p.add_argument('--llvm-include',type=Path,default=Path('/usr/lib/llvm-18/include'))
p.add_argument('--output',type=Path,default=Path(__file__).resolve().parents[1]/'crates/bald-driver-options/src')
a=p.parse_args()
for driver in ['ELF','MachO','COFF','MinGW']:
    source=a.source_dir/(driver+'.td')
    data=json.loads(subprocess.check_output(['llvm-tblgen','--dump-json','-I',str(a.llvm_include),str(source)]))
    rules={}
    for key in data['!instanceof']['Option']:
        row=data[key];kind=row['Kind']['def']
        if kind in ['KIND_INPUT','KIND_UNKNOWN']:continue
        arity={'KIND_FLAG':0,'KIND_SEPARATE':1,'KIND_JOINED':2,'KIND_JOINED_OR_SEPARATE':3,'KIND_MULTIARG':4+row['NumArgs']}[kind]
        for prefix in row['Prefixes']:
            token=prefix+row['Name']
            if driver=='COFF':token=token.lower()
            assert token not in rules or rules[token]==arity,(driver,token)
            rules[token]=arity
    url='https://github.com/llvm/llvm-project/blob/1b9c0d5ff9bbe7634aead059efe6b11a7eeba145/lld/'+driver+'/Options.td'
    output='# '+url+'\n# source SHA256 '+hashlib.sha256(source.read_bytes()).hexdigest()+'\n'
    output+=''.join(str(arity)+' '+token+'\n' for token,arity in sorted(rules.items()))
    (a.output/(driver.lower()+'.txt')).write_text(output)
