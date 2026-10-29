#!/usr/bin/env python3
"""Matched optimized instruction controls for F1384--F1400."""
from pathlib import Path
import runpy


def affected_controls(root, run, cases):
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fifth10.py')))['cross_controls'](root, run, cases)
    script = root / 'at-control.ld'
    script.write_text('SECTIONS { .text 0x400000 : AT(0x300000) { *(.text) } .rodata : { *(.rodata*) } }')
    cases['gnu-at-inheritance-control'] = ['-T',script.name,'m0.o']
    script = root / 'nested-align.ld'
    script.write_text('SECTIONS { .text 0x400000 : { *(.text) } ' + ''.join(f's{i} = ALIGN(ALIGN({i*256},16),32);' for i in range(2048))+' }')
    cases['lld-nested-align-dense'] = ['-flavor','gnu','-T',script.name,'m0.o']
    for width in [32,64]:
        source=root/('wasm'+str(width)+'.c')
        source.write_text('static int f(int x){return x+1;} int (*p)(int)=f; int g(void){return p(41);}')
        run(['clang','--target=wasm'+str(width)+'-unknown-unknown','-O1','-fPIC','-c',source,'-o',source.stem+'.o'])
        cases[f'wasm-{width}-ordinary']=['-flavor','wasm','--no-entry','--export=g',*(['-mwasm64'] if width==64 else []),source.stem+'.o']
        if width==32: cases['wasm-32-pic']=['-flavor','wasm','--no-entry','--export=g','-shared','--experimental-pic',source.stem+'.o']
    ext=root/'reexport.tbd'
    ext.write_text('--- !tapi-tbd-v3\narchs: [ x86_64 ]\nplatform: macosx\ninstall-name: /q/libq.dylib\nexports:\n  - archs: [ x86_64 ]\n    symbols: [ '+', '.join('_q'+str(i) for i in range(512))+' ]\n...\n')
    cases['macho-reexport-dense']=['-arch','x86_64','-platform_version','macos','11.0','11.0','-dylib','-install_name','/q/libre.dylib',*sum((['-exported_symbol','_q'+str(i)] for i in range(512)),[]),'macho-strong.o','libSystem.tbd',ext.name]
    source=root/'pe-dense.c'
    source.write_text(''.join(f'int fn{i}(int x){{return x+{i};}}\n' for i in range(512))+'int mainCRTStartup(void){return fn0(42);}')
    run(['clang','--target=x86_64-pc-windows-msvc','-g','-gcodeview','-O0','-c',source,'-o','pe-dense.obj'])
    cases['pe-debug-dense']=['/debug','/pdb:'+str(root/'out.pdb'),'/nodefaultlib','/entry:mainCRTStartup','/subsystem:console','pe-dense.obj']
    cfi=[]
    for i in range(32):
        source=root/f'cfi{i}.s'
        source.write_text(f'.globl cfi{i}\n.type cfi{i},@function\ncfi{i}:\n.cfi_startproc\nret\n.cfi_endproc\n')
        run(['as',source,'-o',source.with_suffix('.o')]);cfi.append(source.with_suffix('.o').name)
    cases['gnu-ordinary-cfi-dense']=['-pie','--no-dynamic-linker','--entry=cfi0',*cfi]
    cases['gnu-remap-no-match']=['--remap-inputs=unused.o=unused2.o',*('m'+str(i)+'.o' for i in range(32))]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](affected_controls)
