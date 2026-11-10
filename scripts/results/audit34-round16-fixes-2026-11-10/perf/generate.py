from pathlib import Path
import subprocess
p=Path(__file__).parent
n=256
for unit in range(n):
    s=['.section .note.GNU-stack,"",@progbits']
    for j in range(128):
        i=unit*128+j
        s += [f'.section .text.f{i},"ax",@progbits',f'.global f{i}',f'.type f{i},@function',f'f{i}:']
        if i+1<n*128: s += [f'call f{i+1}']
        else: s += ['mov $42,%eax']
        s += ['ret',f'.size f{i},.-f{i}']
    s += ['.section .rodata.str1.1,"aMS",@progbits,1', '.string "retained string '+str(unit)+'"', '.data',f'.quad {unit}', '.section .extra,"aw",@progbits',f'.quad f{unit*128}']
    (p/f'u{unit}.s').write_text('\n'.join(s)+'\n')
    subprocess.run(['as','-o',str(p/f'u{unit}.o'),str(p/f'u{unit}.s')],check=True)
(p/'start.s').write_text('.global _start\n.text\n_start:\ncall f0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
subprocess.run(['as','-o',str(p/'start.o'),str(p/'start.s')],check=True)
(p/'insert.ld').write_text('SECTIONS { .extra : { . = ALIGN(16); *(.extra) } } INSERT AFTER .data;\n')
(p/'inputs.rsp').write_text('\n'.join([str(p/'start.o')]+[str(p/f'u{i}.o') for i in range(n)]))
