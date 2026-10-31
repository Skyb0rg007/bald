#!/usr/bin/env python3
"""COMDAT, glibc marker, ICF, TLS and link-order regressions F1824–F1829."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from correctness_elf_support import Elf

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as tmp:
    def run(*args, ok=True):
        p = subprocess.run(args, cwd=tmp, env=dict(os.environ, BALD_CACHE='0'), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if ok: assert p.returncode == 0, (args, p.stderr)
        return p
    def asm(name, source):
        Path(tmp, name+'.s').write_text(source)
        run('as', name+'.s', '-o', name+'.o')
        return name+'.o'
    def link(lld, *args, ok=True):
        return run(binary, *(['-flavor','gnu'] if lld else []), *args, '-o', 'out', ok=ok)
    a = asm('a', '.section .text.G,"axG",@progbits,G,comdat\n.globl G\nG: ret\n')
    body = '.section .text.G,"axG",@progbits,G,comdat\n.globl G\nG: ret\n.section .data.G,"awG",@progbits,G,comdat\n.weak wextra\nwextra: .long 2\n'
    b = asm('b', body + '.globl extra\nextra: .long 1\n.globl usym\n.type usym,@gnu_unique_object\nusym: .long 3\n')
    cw = asm('cw', '.text\n.weak extra\n.globl getx\ngetx: movq extra@GOTPCREL(%rip),%rax\nret\n')
    selfref = asm('selfref', body+'.globl extra\nextra: .quad extra\n.globl usym\n.type usym,@gnu_unique_object\nusym: .quad usym\n')
    for lld in [False, True]:
        link(lld, '-shared', a,b)
        syms = run('readelf','--dyn-syms','--wide','out').stdout
        assert 'wextra' in syms, syms
        assert ('extra' in '\n'.join(x for x in syms.splitlines() if ' wextra' not in x)) == lld, syms
        if lld: assert any('UNIQUE' in x and 'usym' in x for x in syms.splitlines()), syms
        if lld:
            link(lld, '--no-gnu-unique', '-shared', a,b)
            syms=run('readelf','-sW','out').stdout
            assert all('GLOBAL' in x for x in syms.splitlines() if x.endswith(' usym')), syms
        link(lld, '-shared', a,selfref)
        syms=run('readelf','--dyn-syms','--wide','out').stdout
        assert any(x.endswith(' extra') for x in syms.splitlines()) == lld, syms
        assert any(x.endswith(' usym') for x in syms.splitlines()) == lld, syms
        link(lld, '-shared', cw,a,selfref)
        syms=run('readelf','--dyn-syms','--wide','out').stdout
        assert any(x.endswith(' extra') for x in syms.splitlines()) == lld, syms
        link(lld, '-shared', cw,a,b)
        syms=run('readelf','--dyn-syms','--wide','out').stdout
        assert any(x.endswith(' extra') for x in syms.splitlines()) == lld, syms
        link(lld, '-r', a,b)
        syms = run('readelf','-sW','out').stdout
        assert 'wextra' in syms, syms
        if lld:
            assert 'extra' in syms and 'usym' in syms, syms
            link(lld, '-pie', '-E', '-e', 'G', a,b)
            syms=run('readelf','-sW','out').stdout
            assert 'wextra' in syms and 'extra' in syms and 'usym' in syms, syms
    weak = asm('weak', body+'.text\n.globl user\nuser: movq wextra@GOTPCREL(%rip),%rax\nret\n')
    strong = asm('strong', '.text\n.globl other\nother: movq wextra@GOTPCREL(%rip),%rax\nret\n')
    for lld in [False, True]:
        link(lld, '-e','user',a,weak)
        if not lld: assert link(lld, '-e','other',a,weak,strong,ok=False).returncode != 0
    lo = asm('lo', '.text\n.globl _start\n_start: call f_lo\nret\n.section .text.f_lo,"ax",@progbits\nf_lo: ret\n.section .meta_other,"o",@progbits,.text.f_lo\n.quad f_lo3\n.section .text.f_lo3,"ax",@progbits\n.globl f_lo3\nf_lo3: ret\n')
    for lld in [False, True]:
        link(lld,'--gc-sections',lo)
        assert 'f_lo3' in run('nm','out').stdout
        assert '.meta_other' in run('readelf','-SW','out').stdout
        assert '00000000 00000000' not in run('objdump','-s','-j','.meta_other','out').stdout
    for name in ['__libc_atexit','__libc_IO_vtables','__libc_subfreeres','__libc_freeres_ptrs','other_set']:
        for referenced in [False,"strong","weak"]:
            obj = asm('set', (('.weak __start_'+name+'\n') if referenced == 'weak' else '')+'.text\n.globl _start\n_start: '+('lea __start_'+name+'(%rip),%rax\n' if referenced else '')+'ret\n.section '+name+',"a",@progbits\n.quad 123\n')
            result=link(True,'--gc-sections',obj,ok=False)
            if referenced == 'strong' and name == 'other_set':
                assert result.returncode != 0
                continue
            assert result.returncode == 0, result.stderr
            assert (name in run('readelf','-SW','out').stdout) == (referenced and name.startswith('__libc_')), (name,referenced)
    # A collected input set can still resolve its markers from a needed DSO.
    Path(tmp,'provider.c').write_text('int arr[3]={5,6,7}; extern int __start_myset[3] __attribute__((alias("arr"))); __asm__(".globl __stop_myset\\n.set __stop_myset, arr+12"); int lfun(void){return 0;}')
    run('gcc','-fPIC','-shared','provider.c','-o','libmarker.so')
    Path(tmp,'marker-main.c').write_text('extern int __start_myset[] __attribute__((weak)), __stop_myset[] __attribute__((weak)); static int me __attribute__((used,section("myset")))=1; int lfun(void); int main(void){int n=0,s=0; for(int*p=__start_myset;p<__stop_myset;p++){n++;s+=*p;} return !(n==3 && s==18 && lfun()==0);}')
    run('gcc','-O1','-fPIC','-c','marker-main.c','-o','marker-main.o')
    driver=Path(tmp,'ld.lld')
    driver.write_text('#!/usr/bin/env python3\nimport os,sys\nos.execv('+repr(binary)+', ['+repr(binary)+', "-flavor", "gnu", *sys.argv[1:]])\n')
    driver.chmod(0o755)
    for pie in ['-pie','-no-pie']:
        run('gcc','-B'+tmp+'/', '-fuse-ld=lld',pie,'marker-main.o','-L.','-lmarker','-Wl,-rpath,.','-Wl,--gc-sections','-o','out')
        run('./out')
    for kind in ["cfi", "personality", "lsda"]:
        lsda = kind == "lsda"
        source = '.data\n.quad f1, f2\n.text\n.globl _start\n_start: ret\n'
        for i in [1,2]:
            source += f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:\n.cfi_startproc\n'
            if lsda: source += f'.cfi_lsda 0x1b, table{i}\n'
            elif kind == 'personality': source += f'.cfi_personality 0x1b, pers{i}\n'
            else: source += f'.cfi_def_cfa_offset {8*i}\n'
            source += 'ret\n.cfi_endproc\n'
            if lsda: source += f'.section .gcc_except_table.f{i},"a",@progbits\ntable{i}: .byte 0\n'
        if kind == 'personality': source += '.data\npers1: .quad 0\npers2: .quad 0\n'
        obj=asm('icf',source)
        Path(tmp,'icf.s').write_text(source+'\n.addrsig\n')
        run('clang','-c','icf.s','-o',obj)
        for mode in ['all','safe']:
            link(True,'--icf='+mode,obj)
            elf=Elf(Path(tmp)/'out')
            pointers=elf.section_bytes(elf.sections['.data'])[:16]
            assert (pointers[:8] == pointers[8:16]) != lsda, (kind,mode,pointers.hex())
print('F1824–F1827, F1829 passed')
