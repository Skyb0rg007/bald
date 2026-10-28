#!/usr/bin/env python3
"""Selected symbol, COMMON and partial-link correctness regressions."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf
from correctness_elf_facts import elf as facts

class Symbols(Audit):
    def test_f1021_glibc_linkonce_thunks_keep_first_definition(self):
        for name in ['__x86.get_pc_thunk.bx']:
            old = self.obj('old', f'.section .gnu.linkonce.t.{name},"ax"\n.globl {name}\n{name}: mov $2,%eax\nret\n', target='i386-linux-gnu')
            for group in ['', '.section .text.thunk,"axG",@progbits,unrelated,comdat\n']:
                new = self.obj('new', f'.globl _start\n_start: call {name}\nmov %eax,%ebx\nmov $1,%eax\nint $0x80\n{group}.globl {name}\n{name}: mov $1,%eax\nret\n', target='i386-linux-gnu')
                for order, status in [([old,new],2),([new,old],1)]:
                    for reference in [True,False]:
                        result, image = self.link('ld.lld', order, reference=reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(self.tool([image]).returncode,status)
                result, _ = self.link('bald',[old,new])
                self.assertNotEqual(result.returncode,0)

    def test_f1032_discarded_global_relocations_use_symbol_zero(self):
        obj = self.obj('discard','.section .discard,"aw"\n.globl there\nthere: .long 2\n.data\n.quad there\n')
        script = self.root/'discard.ld'
        script.write_text('SECTIONS { /DISCARD/ : { *(.discard) } }')
        start = self.obj('start','.globl _start\n_start: ret\n')
        for reference in [True,False]:
            result, image = self.link('ld.lld',[obj],['-r','-T',script],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            parsed = facts(image)
            self.assertNotIn('there',parsed['symbols'])
            self.assertEqual(len(parsed['relocations']),1)
            self.assertEqual(parsed['relocations'][0]['symbol']['name'],'')
            result, _ = self.link('ld.lld',[start,image],output='final',reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_f1035_lld_common_storage_precedes_input_bss(self):
        obj = self.obj('common','.globl _start,before\n_start: ret\n.bss\nbefore: .zero 7\n.comm common,4,4\n.comm second,8,8\n.data\n.quad common,second,before\n')
        for reference in [True,False]:
            result,image = self.link('ld.lld',[obj],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            syms = facts(image)['symbols']
            self.assertLess(syms['common']['value'],syms['before']['value'])
            self.assertLess(syms['second']['value'],syms['before']['value'])
            self.assertEqual(syms['common']['value']%4,0)
            self.assertEqual(syms['second']['value']%8,0)
            words=struct.unpack('<3Q',elf(image)['sections']['.data'][1])
            self.assertEqual(words,tuple(syms[name]['value'] for name in ['common','second','before']))

    def test_f1037_lld_start_stop_ignore_version_patterns(self):
        obj=self.obj('bounds','.section my_sec,"aw"\n.long 1\n.text\n.globl f\nf: mov __start_my_sec@GOTPCREL(%rip),%rax\nmov __stop_my_sec@GOTPCREL(%rip),%rax\nret\n')
        script=self.root/'version.map'
        for text in ['{ global: f; local: *; };','V1 { global: *; };']:
            script.write_text(text)
            for reference in [True,False]:
                result,image=self.link('ld.lld',[obj],['-shared','--version-script',script],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                output=self.checked(['readelf','--dyn-syms','--wide',image]).decode()
                for name in ['__start_my_sec','__stop_my_sec']:
                    lines=[line for line in output.splitlines() if name in line]
                    self.assertEqual(len(lines),1,output)
                    self.assertIn('GLOBAL PROTECTED',lines[0])
                    self.assertNotIn('@',lines[0])

    def test_f462_gnu_as_needed_uses_pre_gc_strong_references(self):
        lib=self.obj('library','.globl libfn\n.type libfn,@function\nlibfn: ret\n')
        result,so=self.link('bald',[lib],['-shared','-soname','libgc.so'],output='libgc.so',reference=True)
        self.assertEqual(result.returncode,0,result.stderr)
        obj=self.obj('collected','.section .text.start,"ax"\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ncall libfn\n')
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                result,image=self.link(flavor,[obj,so],['--gc-sections','--as-needed'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                output=self.checked(['readelf','-dW',image]).decode()
                self.assertEqual('libgc.so' in output,flavor=='bald',output)
                symbols=self.checked(['readelf','-sW',image]).decode()
                self.assertNotIn('libfn',symbols)

    def test_f1025_dropped_weak_provider_matches_no_provider(self):
        for target in ['x86_64-linux-gnu','i386-linux-gnu']:
            target_flags=['-m','elf_i386'] if target.startswith('i386') else []
            keep=self.obj('keep','.globl other\n.type other,@function\nother: ret\n',target=target)
            drop=self.obj('drop','.globl baz\n.type baz,@function\nbaz: ret\n',target=target)
            libraries=[]
            for name,obj in [('keep',keep),('drop',drop)]:
                result,so=self.link('bald',[obj],target_flags+['-shared','-soname',name+'.so'],output=name+'.so',reference=True)
                self.assertEqual(result.returncode,0,result.stderr)
                libraries.append(so)
            word='.quad' if target.startswith('x86_64') else '.long'
            got='mov baz@GOTPCREL(%rip),%eax' if target.startswith('x86_64') else 'mov baz@GOT(%ebx),%eax'
            for body in ['call baz','.data\n'+word+' baz',got]:
                obj=self.obj('weak','.globl _start\n_start: call other\n.weak baz\n'+body+'\n',target=target)
                for mode in [[],['-pie'],['-shared']]:
                    expected=None
                    for reference in [True,False]:
                        outputs=[]
                        for supplied in [False,True]:
                            args=[obj,libraries[0]]+(['--as-needed',libraries[1]] if supplied else [])
                            result,image=self.link('bald',args,target_flags+mode,reference=reference)
                            if reference and result.returncode:
                                outputs.append(None)
                                continue
                            if expected==[None,None]:
                                self.assertNotEqual(result.returncode,0)
                                outputs.append(None)
                                continue
                            self.assertEqual(result.returncode,0,result.stderr)
                            relocs=self.checked(['readelf','-rW',image]).decode()
                            # Compare loader binding policy, independent of image addresses.
                            outputs.append(sorted(tuple(line.split()[2:3]+line.split()[4:]) for line in relocs.splitlines() if ' baz ' in line))
                        self.assertEqual(outputs[0],outputs[1],(target,body,mode,reference,outputs))
                        if reference: expected=outputs
                        elif not (mode == ['-pie'] and body.startswith('.data')):
                            self.assertEqual(outputs,expected,(target,body,mode))

if __name__ == '__main__':
    Symbols.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
