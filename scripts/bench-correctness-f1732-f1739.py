#!/usr/bin/env python3
"""Compare two optimized ELF linkers on workloads with the linker cache disabled."""
import subprocess, pathlib, tempfile, time, statistics, os, sys, json, resource
baseline,candidate=map(lambda p:str(pathlib.Path(p).resolve()),sys.argv[1:3])
with tempfile.TemporaryDirectory() as tmp:
 os.chdir(tmp)
 for label, binary in [('baseline', baseline), ('candidate', candidate)]:
  pathlib.Path(label).mkdir(); pathlib.Path(label, 'ld').symlink_to(binary)
 baseline = str(pathlib.Path(tmp, 'baseline', 'ld')); candidate = str(pathlib.Path(tmp, 'candidate', 'ld'))
 source='\n'.join(f'.section .text.f{i},"ax"\n.globl f{i}\nf{i}: call ext@PLT\n mov gv@GOTPCREL(%rip), %rax\n ret\n.section .data.p{i},"aw"\n.quad f{i}' for i in range(3000))+'\n.data\n.globl gv\ngv: .quad 1\n'
 pathlib.Path('bench.s').write_text(source)
 subprocess.run(['as','bench.s','-o','bench.o'],check=True)
 pathlib.Path('bench.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) } }')
 pathlib.Path('many.ld').write_text('SECTIONS { . = 0x10000; '+''.join(f'.f{i} : {{ *(.text.f{i}) }} ' for i in range(3000))+' .data : { *(.data*) } }')
 env=dict(os.environ,BALD_CACHE='0')
 results={}
 for label,flags in [('default',['-shared']),('gnu-script',['-shared','-T','bench.ld']),('many-outputs',['-shared','-T','many.ld'])]:
  if len(sys.argv)>4 and label != sys.argv[4]: continue
  flags = ['--no-fork', *flags]
  samples={'baseline':[],'candidate':[]}
  cpu_samples={'baseline':[],'candidate':[]}
  for i in range(4 + (int(sys.argv[3]) if len(sys.argv)>3 else 20)):
   order=[('baseline',baseline),('candidate',candidate)]
   if i%2:order.reverse()
   for name,binary in order:
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    start=time.perf_counter();subprocess.run([binary,*flags,'bench.o','-o','bench.out'],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    elapsed=time.perf_counter()-start
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    if i>=4:
     samples[name].append(elapsed)
     cpu_samples[name].append(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)
  med={name:statistics.median(v) for name,v in samples.items()}
  results[label]={'median_seconds':med,'candidate_over_baseline':med['candidate']/med['baseline'],'samples':samples,'cpu_samples':cpu_samples,'cpu_median_seconds':{name:statistics.median(v) for name,v in cpu_samples.items()}}
 print(json.dumps(results,indent=2))
