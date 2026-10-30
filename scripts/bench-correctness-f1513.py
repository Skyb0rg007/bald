#!/usr/bin/env python3
"""Matched unchanged-output controls for Wasm table ABI selection."""
from pathlib import Path
import runpy
from correctness_wasm_table_support import table_flags

def controls(root,run,cases):
    for target in ('wasm32','wasm64'):
        name=target+'-indirect'
        source=root/(name+'.c')
        source.write_text('int h(int x){return x+40;} int(*hp)(int)=h;'+''.join(
            f'int run{i}(int x){{return hp(x)+{i};}}' for i in range(256)))
        run(['clang','--target='+target,'-O2','-c',source.name,'-o',name+'.o'])
        flags=['-flavor','wasm','--no-entry','--export-all']
        if target=='wasm64':flags+=['-mwasm64']
        cases['wasm-'+target[4:]+'-indirect']=[*flags,name+'.o']
        if target=='wasm64':
            run(['clang','--target=wasm64','-O2','-S',source.name,'-o','legacy.s'])
            assembly=root/'legacy.s'
            assembly.write_text(assembly.read_text().replace('\tcall_indirect','\ti32.wrap_i64\n\tcall_indirect'))
            run(['clang','--target=wasm64','-c','legacy.s','-o','legacy.o'])
            obj=root/'legacy.o';data=bytearray(obj.read_bytes())
            for at,flag in table_flags(data):data[at]=flag&~4
            obj.write_bytes(data)
            cases['wasm-64-legacy']=[*flags,'legacy.o']

if __name__=='__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
