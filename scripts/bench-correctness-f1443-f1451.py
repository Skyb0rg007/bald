#!/usr/bin/env python3
"""Matched optimized instruction controls for F1443--F1451."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    source = root / 'excluded.c'
    source.write_text('int api(void){return 42;}')
    run(['clang', '-flto', '-fPIC', '-c', source, '-o', 'excluded.o'])
    run(['ar', 'rcs', 'excluded.a', 'excluded.o'])
    cases['lld-excluded-ir-owner'] = ['-flavor', 'gnu', '-m', 'elf_x86_64',
                                    '-shared', '--whole-archive', 'excluded.a', '--exclude-libs=ALL']
    script = root / 'info.ld'
    script.write_text('SECTIONS { .text 0x400000 : { *(.text) } '
                      '.x (INFO) : { *(.rodata*) } }')
    cases['gnu-info-contents'] = ['-T', script.name, 'm0.o']
    source = root / 'tls.s'
    source.write_text('.globl _start\n.text\n_start:ret\n.section .tdata,"awT",@progbits\n.long 42\n')
    run(['as', source, '-o', 'tls.o'])
    cases['lld-tls-ordinary'] = ['-flavor', 'gnu', 'tls.o']
    source = root / 'macho-imports.s'
    source.write_text('.data\n' + ''.join(f'.quad _dep{i}\n' for i in range(512)))
    run(['clang', '--target=x86_64-apple-macos11', '-c', source, '-o', 'macho-imports.o'])
    stub = root / 'imports.tbd'
    stub.write_text('--- !tapi-tbd-v3\narchs: [ x86_64 ]\nplatform: macosx\n'
                    'install-name: /imports.dylib\nexports:\n  - archs: [ x86_64 ]\n'
                    '    symbols: [ ' + ', '.join('_dep'+str(i) for i in range(512)) + ' ]\n...\n')
    cases['macho-chained-strong-imports'] = ['-arch', 'x86_64', '-platform_version',
                                            'macos', '13', '13', '-dylib',
                                            'macho-imports.o', stub.name]
    source = root / 'pe.c'
    source.write_text('__declspec(dllexport) int api(void){return 42;} '
                      'int mainCRTStartup(void){return api();}')
    run(['clang', '--target=x86_64-pc-windows-msvc', '-fdata-sections', '-c',
         source, '-o', 'pe.obj'])
    cases['pe-mingw-export-control'] = ['/nodefaultlib', '/entry:mainCRTStartup',
                                       '/subsystem:console', '/export-all-symbols', '/lldmingw', 'pe.obj']
    source = root / 'pe-local.s'
    source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n'
                      '.section .rdata,"dr"\n.Llocal:.long 42\n')
    run(['clang', '--target=x86_64-pc-windows-msvc', '-c', source, '-o', 'pe-local.obj'])
    cases['pe-discard-local'] = ['/nodefaultlib', '/entry:mainCRTStartup',
                               '/subsystem:console', '/discard-section:.rdata', 'pe-local.obj']
    source = root / 'stdcall.c'
    source.write_text('__declspec(dllexport) int __stdcall api(int x){return x+1;} '
                      'int mainCRTStartup(void){return 0;}')
    run(['clang', '--target=i686-pc-windows-msvc', '-c', source, '-o', 'stdcall.obj'])
    cases['pe-stdcall-control'] = ['/nodefaultlib', '/entry:mainCRTStartup',
                                 '/subsystem:console', 'stdcall.obj']
    cases['pe-discard-absent'] = ['/nodefaultlib', '/entry:mainCRTStartup',
                                '/subsystem:console', '/discard-section:.absent', 'pe.obj']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
