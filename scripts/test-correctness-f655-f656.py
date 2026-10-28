#!/usr/bin/env python3
"""Wrapping transfers resolved binding but keeps original visibility."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary=Path(sys.argv.pop(1)).resolve()


class WrapMetadata(Audit):
    def test_f655_weak_only_reference_does_not_extract_wrapper(self):
        main=self.obj('main','.globl _start\n.weak s2\n_start: mov s2@GOTPCREL(%rip),%rax\ntest %rax,%rax\njz 1f\ncall *%rax\njmp 2f\n1: mov $7,%eax\n2: mov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper=self.obj('wrapper','.globl __wrap_s2\n__wrap_s2: mov $42,%eax\nret\n')
        archive=self.root/'wrapper.a';self.checked(['ar','rcs',archive,wrapper])
        for reference in [True,False]:
            r,p=self.link('ld.lld',[main,archive],['--wrap=s2'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(self.tool([p]).returncode,7)

    def test_f655_forced_weak_original_does_not_extract_archived_wrapper(self):
        original=self.obj('archive-weak-original','.weak s2\ns2: mov $13,%eax\nret\n')
        wrapper=self.obj('archive-wrapper','.globl __wrap_s2\n__wrap_s2: mov $42,%eax\nret\n')
        archive=self.root/'forced-wrapper.a'
        self.checked(['ar','rcs',archive,wrapper])
        for target,status in [('s2',7),('__wrap_s2',42)]:
            main=self.obj('archive-main','.globl _start\n_start: mov '+target+'@GOTPCREL(%rip),%rax\ntest %rax,%rax\njz 1f\ncall *%rax\njmp 2f\n1: mov $7,%eax\n2: mov %eax,%edi\nmov $60,%eax\nsyscall\n')
            for objects in [[original,main,archive],[main,original,archive]]:
                for reporting in [[],['--why-extract='+str(self.root/'forced-weak.why')],
                                  ['-Map='+str(self.root/'forced-weak.map')]]:
                    for reference in [True,False]:
                        result,image=self.link('ld.lld',objects,['--wrap=s2','-u','s2',*reporting],reference=reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(self.tool([image]).returncode,status)
                        symbols=self.checked(['llvm-readelf','--symbols',image]).decode()
                        definitions=[line for line in symbols.splitlines()
                                     if line.split()[-1:]==['__wrap_s2'] and line.split()[6]!='UND']
                        self.assertEqual(bool(definitions),target=='__wrap_s2')

    def test_f655_defined_strong_original_makes_wrapper_reference_strong(self):
        original=self.obj('original','.globl s2\ns2: ret\n')
        weak=self.obj('weak','.globl _start\n.weak s2\n_start: mov s2@GOTPCREL(%rip),%rax\nret\n')
        for reference in [True,False]:
            r,_=self.link('ld.lld',[original,weak],['--wrap=s2'],reference=reference)
            self.assertNotEqual(r.returncode,0,r.stderr)
            self.assertIn(b'__wrap_s2',r.stderr)

    def test_f655_weak_definition_transfers_weak_binding_even_from_strong_reference(self):
        original=self.obj('original','.weak s2\ns2: ret\n')
        main=self.obj('main','.globl _start\n_start: mov s2@GOTPCREL(%rip),%rax\nret\n')
        for reference in [True,False]:
            r,_=self.link('ld.lld',[original,main],['--wrap=s2'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)

    def test_f655_weak_definition_preserves_independent_wrapper_demands(self):
        for absolute in [False,True]:
            definition='.set s2,17' if absolute else 's2: ret'
            original=self.obj('weak-original','.weak s2\n'+definition+'\n')
            main=self.obj('strong-original-reference','.globl _start\n_start: ret\n.data\n.quad s2\n')
            direct=self.obj('direct-wrapper-reference','.data\n.quad __wrap_s2\n')
            for forced in [[],['-u','s2'],['-u','__wrap_s2']]:
                for direct_reference in [False,True]:
                    objects=[original,main]+([direct] if direct_reference else [])
                    for order in [objects,list(reversed(objects))]:
                        statuses=[]
                        for reference in [True,False]:
                            result,_=self.link('ld.lld',order,['--wrap=s2',*forced],reference=reference)
                            statuses.append(result.returncode==0)
                            if result.returncode:
                                self.assertIn(b'__wrap_s2',result.stderr)
                        self.assertEqual(statuses[1],statuses[0],(absolute,forced,direct_reference))

    def test_f655_explicit_wrapper_roots_keep_their_independent_demand(self):
        original=self.obj('extern-weak-original','.weak s2\ns2: ret\n')
        main=self.obj('extern-main','.globl _start\n_start: ret\n.data\n.quad s2\n')
        script=self.root/'extern-wrapper.ld'
        script.write_text('EXTERN(__wrap_s2)\n')
        for flavor,flags in [('ld.lld',['-T',script]),('bald',['--require-defined=__wrap_s2'])]:
            for order in [[original,main],[main,original]]:
                for reference in [True,False]:
                    result,_=self.link(flavor,order,['--wrap=s2',*flags],reference=reference)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(b'__wrap_s2',result.stderr)

    def test_f655_same_file_strong_definition_still_demands_wrapper(self):
        original=self.obj('same-file-original','.globl s2,_start\ns2: ret\n_start: call s2\nret\n')
        main=self.obj('same-file-other','.globl other\nother: ret\n')
        for order in [[original,main],[main,original]]:
            for reference in [True,False]:
                result,_=self.link('ld.lld',order,['--wrap=s2'],reference=reference)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'__wrap_s2',result.stderr)

    def test_f656_original_visibility_does_not_hide_wrapper(self):
        original=self.obj('original','.globl s1,__wrap_s1,_start\ns1: ret\n__wrap_s1: ret\n_start: jmp s1\n')
        hidden=self.obj('hidden','.data\n.hidden s1\n.quad s1\n')
        for reference in [True,False]:
            r,p=self.link('ld.lld',[original,hidden],['--wrap=s1','-E','-pie'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            symbols=self.checked(['llvm-readelf','--dyn-syms',p]).decode()
            self.assertRegex(symbols,r'(?m)\b__wrap_s1\s*$')
            self.assertNotRegex(symbols,r'(?m)\bs1\s*$')

    def test_f656_hidden_original_cannot_bind_real_reference_to_dso(self):
        original=self.obj('provider','.globl s1\ns1: ret\n')
        r,dso=self.link('ld.lld',[original],['-shared'],reference=True,output='libe.so')
        self.assertEqual(r.returncode,0,r.stderr)
        hidden=self.obj('hidden','.weak s1\n.hidden s1\n.data\n.quad s1\n')
        wrapper=self.obj('wrapper','.globl __wrap_s1,_start\n__wrap_s1: jmp __real_s1\n_start: ret\n')
        for reference in [True,False]:
            r,_=self.link('ld.lld',[hidden,wrapper,dso],['--wrap=s1'],reference=reference)
            self.assertNotEqual(r.returncode,0,r.stderr)
            self.assertIn(b's1',r.stderr)


if __name__=='__main__':unittest.main()
