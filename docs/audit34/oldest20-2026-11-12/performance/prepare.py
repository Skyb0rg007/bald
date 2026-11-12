#!/usr/bin/env python3
"""Generate a small same-input diagnostic corpus, outside the tracked tree."""
import json,pathlib,subprocess
root=pathlib.Path(__file__).resolve().parent
corpus=root/'corpus'; corpus.mkdir(exist_ok=True)
def run(*args):
 p=subprocess.run(args,cwd=corpus,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 if p.returncode: raise RuntimeError(f'{args}: {p.stderr}')
def write(name,text): (corpus/name).write_text(text)
# Thousands of functions, globals and separately allocated sections.
N=1536
write('many.c','\n'.join(f'__attribute__((noinline)) int f{i}(void){{return {i};}}\n__attribute__((section("slot{i}"))) int v{i}={i};' for i in range(N))+'\nint result(void){return f56()+v21;}\n')
write('start.s','.text\n.globl _start\n_start:\n call result\n mov %eax,%edi\n mov $60,%eax\n syscall\n.section .note.GNU-stack,"",@progbits\n')
run('gcc','-O1','-ffunction-sections','-fdata-sections','-fno-asynchronous-unwind-tables','-fno-pic','-c','many.c','-o','many.o')
run('gcc','-c','start.s','-o','start.o')
run('objcopy','--strip-symbol=result','many.o','many-aux.o')
# Archive provider/extraction, 32 members each carrying 32 separate symbols.
objects=[]
for i in range(32):
 source=(f'extern int chain{i-1}(void);\n' if i else '')+f'int chain{i}(void){{return '+(f'chain{i-1}()+1;' if i else '1;')+'}\n'
 source+='\n'.join(f'int member{i}_f{j}(void){{return {j};}}' for j in range(32))
 write(f'm{i}.c',source);run('gcc','-O1','-ffunction-sections','-fdata-sections','-fno-asynchronous-unwind-tables','-c',f'm{i}.c','-o',f'm{i}.o');objects.append(f'm{i}.o')
run('ar','crs','libmany.a',*objects)
write('archive.c','extern int chain31(void); int result(void){return chain31()+45;}\n');run('gcc','-O1','-fno-asynchronous-unwind-tables','-c','archive.c','-o','archive.o')
write('script.c','__attribute__((section(".extra"))) const int extra[4]={56,1,2,3}; int val=21; int result(void){return extra[0]+val;}\n');run('gcc','-O1','-fno-asynchronous-unwind-tables','-c','script.c','-o','script.o')
write('normal.ld','SECTIONS { .extra : { KEEP(*(.extra)) } } INSERT AFTER .data;\n')
write('aligned.ld','SECTIONS { .extra : { . = ALIGN(64); KEEP(*(.extra)) } } INSERT AFTER .data;\n')
# GNU explicit dllimport: a supported import path with many native globals.
write('dll.c','__declspec(dllexport) int ext(void){return 21;}\n')
run('x86_64-w64-mingw32-gcc','-O1','-c','dll.c','-o','dll.o')
run('/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld','-shared','-e','0','dll.o','-o','perf.dll','--out-implib=libperf.a')
write('pe-gnu.c','__declspec(dllimport) int ext(void);\n'+'\n'.join(f'int p{i}(void){{return {i};}}' for i in range(512))+'\n'+'\n'.join(f'__attribute__((weak)) int w{i}(void){{return {i};}}' for i in range(128))+'\nint mainCRTStartup(void){return ext()+p56();}\n')
run('x86_64-w64-mingw32-gcc','-O1','-ffunction-sections','-c','pe-gnu.c','-o','pe-gnu.o')
# MSVC optional import remains an import GC root; unrelated native definitions
# stress the helper's rare-path traversal. The entrypoint itself needs no CRT.
write('pe-msvc.c','\n'.join(f'int p{i}(void){{return {i};}}' for i in range(512))+'\nint mainCRTStartup(void){return p77();}\n')
run('clang','--target=x86_64-pc-windows-msvc','-O1','-ffunction-sections','-c','pe-msvc.c','-o','pe-msvc.obj')
run('clang','--target=x86_64-pc-windows-msvc','-O1','-c','dll.c','-o','dll-msvc.obj')
ref=pathlib.Path('/workspace/bald/target/reference-lld/a4af03bf3aa012ec/lld-link')
run(str(ref),'/dll','/noentry','/nodefaultlib','/export:ext','/out:perf-msvc.dll','/implib:perf-msvc.lib','dll-msvc.obj')
rows=[
 dict(name='elf-many',flavor='ld',args=['-e','_start','start.o','many.o'],check='elf',same_bytes=True),
 dict(name='elf-archive',flavor='ld',args=['-e','_start','start.o','archive.o','libmany.a'],check='elf',same_bytes=True),
 dict(name='gnu-partial',flavor='ld',args=['-r','many.o'],check='partial',same_bytes=True),
 dict(name='lld-partial',flavor='ld.lld',args=['-r','many.o'],check='partial',same_bytes=False,note='The fixed symbol insertion order intentionally changes the partial bytes; both final links must run77 and have the same symbols.'),
 dict(name='gnu-insert',flavor='ld',args=['-e','_start','start.o','script.o','many-aux.o','-T','normal.ld'],check='elf',same_bytes=True),
 dict(name='lld-insert-align',flavor='ld.lld',args=['-e','_start','start.o','script.o','many-aux.o','-T','aligned.ld'],check='elf',same_bytes=True),
 dict(name='gnu-pe-import',flavor='x86_64-w64-mingw32-ld',args=['-e','mainCRTStartup','pe-gnu.o','libperf.a'],check='pe',same_bytes=False,note='GNU 2.44 independently requires .idata characteristics 0x40000040; baseline emits 0xc0000000. Verify original PE checksums and normalize only that audited header plus its derived checksum. All remaining bytes must match.'),
 dict(name='msvc-optional-import',flavor='lld-link',args=['/entry:mainCRTStartup','/subsystem:console','/nodefaultlib','/includeoptional:__imp_ext','pe-msvc.obj','perf-msvc.lib'],check='pe',same_bytes=True),
]
(root/'corpus.json').write_text(json.dumps(dict(root=str(corpus),rows=rows),indent=2)+'\n')
print('prepared',len(rows),'rows;',sum(p.stat().st_size for p in corpus.iterdir()),'bytes')
