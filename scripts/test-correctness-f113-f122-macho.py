#!/usr/bin/env python3
"""F116--F122: differential Mach-O policy/coordinate and persistent-edit probes.

No Darwin runtime is asserted. All tool processes have bounded execution.
"""
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
argv = sys.argv[:]
sys.argv = [__file__, BINARY]
reader = load_script('test-macho-link-followup.py')
sys.argv = [__file__, BINARY]
chains = load_script('test-incremental-macho-chains.py')
sys.argv = argv
REFERENCE = reference_lld('ld64.lld')
ROWS = []

class Contracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-f116-')
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        (self.d/'fresh').mkdir()

    def tool(self, *args, fresh=False, ok=True):
        p = subprocess.run(list(map(str,args)), cwd=self.d, capture_output=True,
            text=True, timeout=60, env=dict(os.environ,
            BALD_CACHE='0' if fresh else str(self.d/'cache'), RAYON_NUM_THREADS='1'))
        if ok:self.assertEqual(p.returncode,0,p.stderr)
        return p

    def asm(self, arch, name, source):
        (self.d/(name+'.s')).write_text(source)
        self.tool('clang','-target',arch+'-apple-macos13','-c',name+'.s','-o',name+'.o')

    def link(self, arch, inputs, flags=(), ref=False, fresh=False, ok=True):
        out = 'reference' if ref else 'fresh/out' if fresh else 'out'
        driver = [REFERENCE] if ref else [BINARY,'--no-fork','--threads=1','--stats','--incremental']
        p=self.tool(*driver,'-arch',arch,'-dylib','-platform_version','macos','13','13',
                    '-install_name','/audit',*flags,*inputs,'-o',out,fresh=fresh or ref,ok=ok)
        ROWS.append(dict(test=self.id(),arch=arch,ref=ref,fresh=fresh,status=p.returncode,log=p.stderr))
        return reader.Image(self.d/out) if p.returncode==0 else p

    def dump(self, option, path='out'):
        return self.tool('llvm-objdump','--macho',option,path,fresh=True).stdout

    def nlist_ordinal(self,path,name):
        data=path.read_bytes()
        for command,at in chains.commands(data):
            if command!=2:continue
            offset,count,strings=struct.unpack_from('<III',data,at+8)
            for i in range(count):
                string,kind,section,desc,value=struct.unpack_from('<IBBHQ',data,offset+16*i)
                if data[strings+string:].split(b'\0',1)[0].decode()==name:
                    self.assertEqual(kind&0xe,0)
                    return desc>>8
        self.fail('missing undefined symbol '+name)

    def test_F116_repeated_library_policy(self):
        for arch in ('arm64','x86_64'):
            self.asm(arch,'main','.data\n.globl _ptr\n_ptr:.quad _value\n')
            (self.d/'libsame.tbd').write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /same\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _value ]\n...\n')
            (self.d/'alias.tbd').symlink_to('libsame.tbd') if not (self.d/'alias.tbd').exists() else None
            for policy,reverse in itertools.product(('weak','reexport','upward','needed'),(False,True)):
                requests=['-L.', '-lsame', '-'+policy+'_library','alias.tbd']
                if reverse:requests=['-'+policy+'_library','alias.tbd','-L.','-lsame']
                for ref in (True,False):
                    self.link(arch,['main.o'],requests,ref=ref)
                    text=self.dump('--private-headers','reference' if ref else 'out')
                    kind={'weak':'LC_LOAD_WEAK_DYLIB','reexport':'LC_REEXPORT_DYLIB','upward':'LC_LOAD_UPWARD_DYLIB','needed':'LC_LOAD_DYLIB'}[policy]
                    if ref and policy=='upward':
                        self.assertIn('not yet implemented',ROWS[-1]['log'])
                        kind='LC_LOAD_DYLIB'
                    self.assertEqual(text.count(kind),1,text)
                    self.assertEqual(text.count('name /same '),1,text)
                self.link(arch,['main.o'],requests,fresh=True)

    def test_F117_alias_chains_archives_and_cycles(self):
        for arch in ('arm64','x86_64'):
            self.asm(arch,'use','.data\n.globl _ptr\n_ptr:.quad _a\n')
            # Keep each link in a distinct object so the assembler cannot
            # collapse a chain into a single target before the linker sees it.
            self.asm(arch,'aliases','.globl _a\n_a = _b\n')
            self.asm(arch,'middle','.globl _b\n_b = _target\n')
            self.tool('llvm-ar','rcs','aliases.a','aliases.o','middle.o')
            for storage in (['aliases.o','middle.o'],['middle.o','aliases.o'],['aliases.a']):
                for value in (7,19,0,7):
                    self.asm(arch,'target',f'.data\n.globl _target\n_target:.quad {value}\n')
                    for ref,fresh in ((True,False),(False,False),(False,True)):
                        image=self.link(arch,['use.o',*storage,'target.o'],ref=ref,fresh=fresh,ok=not ref)
                        if isinstance(image,subprocess.CompletedProcess):
                            self.assertIn('support aliasing',image.stderr)
                            continue
                        self.assertEqual(image.symbols['_a'],image.symbols['_target'])
                        self.assertEqual(image.read(image.read(image.symbols['_ptr'])),value)
            self.asm(arch,'cycle','.globl _b\n_b = _a\n')
            for objects in (['use.o','aliases.o','cycle.o'],['use.o','aliases.o']):
                for ref in (True,False):
                    p=self.link(arch,objects,ref=ref,ok=False)
                    self.assertIsInstance(p,subprocess.CompletedProcess)
                    self.assertNotEqual(p.returncode,0)

    def test_F117_partial_alias_private_visibility(self):
        for arch in ('arm64','x86_64'):
            self.asm(arch,'aliases','.globl _a\n_a = _b\n')
            self.asm(arch,'middle','.globl _b\n.private_extern _b\n_b = _target\n')
            self.asm(arch,'use','.data\n.globl _ptr\n_ptr:.quad _a\n')
            for value in (7,19,7):
                self.asm(arch,'target',f'.data\n.globl _target\n_target:.quad {value}\n')
                self.tool(BINARY,'--no-fork','-arch',arch,'-r','aliases.o','middle.o','target.o','-o','partial.o')
                for inputs in (['use.o','aliases.o','middle.o','target.o'],['use.o','partial.o']):
                    image=self.link(arch,inputs)
                    self.assertEqual(image.read(image.read(image.symbols['_ptr'])),value)
                    exports=self.dump('--exports-trie')
                    self.assertIn('_a',exports)
                    self.assertNotIn('_b',exports)

    def test_F118_equal_local_absolute_GOT_edits(self):
        for arch,chained,icf in itertools.product(('arm64','x86_64'),(False,True),(False,True)):
            flags=[*(['--icf=all'] if icf else ['-no_deduplicate']),*([] if chained else ['-no_fixup_chains'])]
            for value in (42,99,0,42):
                for name,val in (('first',value),('second',42)):
                    code='leaq local_abs@GOTPCREL(%rip),%rax\nret\n' if arch=='x86_64' else 'adr x0,Lslot\nldrsw x1,[x0]\nadd x0,x0,x1\nret\nLslot:.long local_abs@GOT - .\n'
                    self.asm(arch,name,f'.text\n.globl _{name}\n_{name}:{code}local_abs={val}\n.subsections_via_symbols\n')
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    image=self.link(arch,['first.o','second.o'],flags,ref=ref,fresh=fresh)
                    for name,val in (('first',value),('second',42)):
                        addr=image.symbols['_'+name];field=addr+(3 if arch=='x86_64' else 16)
                        slot=addr+(7 if arch=='x86_64' else 16)+image.read(field,'<i')
                        if chained:
                            pointers,_=chains.decoded_chains(image.data)
                            if ref and slot in pointers:
                                self.assertEqual(pointers[slot][:2],('rebase',val))
                            else:
                                self.assertNotIn(slot,pointers)
                                self.assertEqual(image.read(slot),val)
                        else:self.assertEqual(image.read(slot),val)

    def test_F119_TLS_boundary_coordinates(self):
        for arch in ('arm64','x86_64'):
            for size in (8,24,0,16,8):
                self.asm(arch,'tls',f'.text\n.globl __tlv_bootstrap\n__tlv_bootstrap:ret\n.section __DATA,__thread_data,thread_local_regular\n.p2align 4\n.globl _begin,_end\n_begin:.space {size},0x55\n_end:\n.section __DATA,__thread_bss,thread_local_zerofill\n.zerofill __DATA,__thread_bss,_zero,32,5\n.section __DATA,__thread_vars,thread_local_variables\n.p2align 3\n.globl _first,_last,_bss\n_first:.quad __tlv_bootstrap,0,_begin\n_last:.quad __tlv_bootstrap,0,_end\n_bss:.quad __tlv_bootstrap,0,_zero\n.subsections_via_symbols\n')
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    image=self.link(arch,['tls.o'],['-no_fixup_chains'],ref=ref,fresh=fresh)
                    first=image.read(image.symbols['_first']+16)
                    end=image.read(image.symbols['_last']+16)
                    bss=image.read(image.symbols['_bss']+16)
                    self.assertEqual(end-first,size)
                    base=min(addr for (seg,sect),(addr,_,_) in image.sections.items() if sect in ('__thread_data','__thread_bss'))
                    self.assertEqual(bss,image.symbols['_zero']-base)

    def test_F119_multiple_templates_and_partial_output(self):
        for arch in ('arm64','x86_64'):
            for size in (8,24,8):
                self.asm(arch,'tls',f'.text\n.globl __tlv_bootstrap\n__tlv_bootstrap:ret\n.section __DATA,__thread_data,thread_local_regular\n.globl _begin,_inner,_end\n_begin:.long 7\n_inner:.space {size-4},0x55\n_end:\n.section __DATA,__thread_vars,thread_local_variables\n.p2align 3\n.globl _first,_interior,_last,_other_desc\n_first:.quad __tlv_bootstrap,0,_begin\n_interior:.quad __tlv_bootstrap,0,_inner\n_last:.quad __tlv_bootstrap,0,_end\n_other_desc:.quad __tlv_bootstrap,0,_other\n')
                self.asm(arch,'other','.section __DATA,__thread_more,thread_local_regular\n.p2align 6\n.globl _other\n_other:.quad 19\n')
                self.tool(BINARY,'--no-fork','-arch',arch,'-r','tls.o','other.o','-o','partial.o')
                for inputs in (['tls.o','other.o'],['partial.o']):
                    for ref,fresh in ((True,False),(False,False),(False,True)):
                        image=self.link(arch,inputs,['-no_fixup_chains'],ref=ref,fresh=fresh)
                        first=image.read(image.symbols['_first']+16)
                        self.assertEqual(image.read(image.symbols['_interior']+16)-first,4)
                        self.assertEqual(image.read(image.symbols['_last']+16)-first,size)
                        self.assertEqual(image.read(image.symbols['_other_desc']+16)-first,
                                         image.symbols['_other']-image.symbols['_begin'])

    def test_F120_special_ordinals_new_imports(self):
        for arch,chained,flat in itertools.product(('arm64','x86_64'),(False,True),(False,True)):
            flags=[*([] if chained else ['-no_fixup_chains']),'-undefined','dynamic_lookup',*(['-flat_namespace'] if flat else [])]
            for name in ('_old','_new','_old'):
                self.asm(arch,'use',f'.data\n.globl _ptr\n_ptr:.quad _old,{name}\n.subsections_via_symbols\n')
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    self.link(arch,['use.o'],flags,ref=ref,fresh=fresh)
                    path='reference' if ref else 'fresh/out' if fresh else 'out'
                    text=self.dump('--chained-fixups' if chained else '--bind',path)
                    self.assertIn(name,text)
                    self.assertIn('flat',text.lower())
                    self.assertEqual(self.nlist_ordinal(self.d/path,name),0xfe)

    def test_F120_bundle_loader_ordinal_on_new_import(self):
        for arch,chained in itertools.product(('arm64','x86_64'),(False,True)):
            self.asm(arch,'loader','.text\n.globl _main,_old,_new\n_main:ret\n_old:ret\n_new:ret\n')
            self.tool(REFERENCE,'-arch',arch,'-platform_version','macos','13','13',
                      '-e','_main','loader.o','-o','loader',fresh=True)
            flags=['-bundle','-bundle_loader','loader',*([] if chained else ['-no_fixup_chains'])]
            for name in ('_old','_new','_old'):
                self.asm(arch,'use',f'.data\n.globl _ptr\n_ptr:.quad _old,{name}\n.subsections_via_symbols\n')
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    self.link(arch,['use.o'],flags,ref=ref,fresh=fresh)
                    path='reference' if ref else 'fresh/out' if fresh else 'out'
                    text=self.dump('--chained-fixups' if chained else '--bind',path)
                    self.assertIn(name,text)
                    self.assertIn('main-executable',text.lower())
                    self.assertEqual(self.nlist_ordinal(self.d/path,name),0xff)

    def test_F120_self_weak_and_ordinary_dylib_sources(self):
        for arch,chained in itertools.product(('arm64','x86_64'),(False,True)):
            (self.d/'provider.tbd').write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /provider\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _external ]\n...\n')
            for value in (7,8,7):
                body=f'mov w0,#{value};ret' if arch=='arm64' else f'mov ${value},%eax;ret'
                self.asm(arch,'sources',f'.text\n.globl _weak,_self\n.weak_definition _weak\n_weak:{body}\n_self:ret\n.data\n.globl _p_self,_p_weak,_p_external\n_p_self:.quad _self\n_p_weak:.quad _weak\n_p_external:.quad _external\n.subsections_via_symbols\n')
                flags=[] if chained else ['-no_fixup_chains']
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    image=self.link(arch,['sources.o','provider.tbd'],flags,ref=ref,fresh=fresh)
                    path='reference' if ref else 'fresh/out' if fresh else 'out'
                    self.assertEqual(self.nlist_ordinal(self.d/path,'_external'),1)
                    if chained:
                        fixups,_=chains.decoded_chains(image.data)
                        self.assertEqual(fixups[image.symbols['_p_self']][:2],('rebase',image.symbols['_self']))
                        self.assertEqual(fixups[image.symbols['_p_external']][1:3],('_external',1))
                        weak=fixups[image.symbols['_p_weak']]
                        self.assertEqual(weak[0],'bind')
                        self.assertEqual(weak[1:3],('_weak',-3))
                    else:
                        self.assertIn('_external',self.dump('--bind',path))
                        self.assertIn('_weak',self.dump('--weak-bind',path))

    def test_F121_hint_toggle_and_body_edits(self):
        arch='arm64'
        self.asm(arch,'data','.data\n.globl _value\n_value:.space 16384\n')
        for disabled in (False,True,False):
            flags=['-ignore_optimization_hints'] if disabled else []
            for value in (7,8,9):
                self.asm(arch,'use',f'.text\n.globl _foo\n_foo:\nL0:adrp x0,_value@PAGE\nL1:add x0,x0,_value@PAGEOFF\nmov w1,#{value}\nret\n.loh AdrpAdd L0,L1\n.subsections_via_symbols\n')
                warm=self.link(arch,['use.o','data.o'],flags)
                cold=self.link(arch,['use.o','data.o'],flags,fresh=True)
                for image in (warm,cold):
                    opcode=image.read(image.symbols['_foo'],'<I')
                    self.assertEqual(opcode&0x9f000000,0x90000000 if disabled else 0x10000000)
                for image in (warm,cold):
                    words=[image.read(image.symbols['_foo']+i,'<I') for i in range(0,16,4)]
                    self.assertEqual(words[2],0x52800001|(value<<5))
                    immediate=((words[0]>>29)&3)|(((words[0]>>5)&0x7ffff)<<2)
                    if immediate&(1<<20):immediate-=1<<21
                    pc=image.symbols['_foo']
                    target=(pc&~4095)+(immediate<<12)+((words[1]>>10)&0xfff) if disabled else pc+immediate
                    self.assertEqual(target,image.symbols['_value'])

    def test_F122_renaming_namespaces_and_alignment(self):
        for arch in ('arm64','x86_64'):
            self.asm(arch,'data','.section __DATA,__original\n.globl _value\n_value:.quad 7\n')
            for flags in (['-rename_section','__DATA','__original','__CUSTOM','__final'],
                          ['-rename_section','__DATA','__original','__CUSTOM','__final','-sectalign','__CUSTOM','__final','100'],
                          ['-rename_segment','__DATA','__CUSTOM','-rename_section','__DATA','__original','__CUSTOM','__final']):
                for ref,fresh in ((True,False),(False,False),(False,True)):
                    image=self.link(arch,['data.o'],flags,ref=ref,fresh=fresh)
                    self.assertIn(('__CUSTOM','__final'),image.sections)
                    self.assertEqual(image.read(image.symbols['_value']),7)
                    if '-sectalign' in flags:self.assertEqual(image.sections['__CUSTOM','__final'][0]%256,0)

    def test_F122_DATA_CONST_alignment_uses_final_name(self):
        for arch,reverse,matching in itertools.product(('arm64','x86_64'),(False,True),(False,True)):
            self.asm(arch,'data','.section __DATA,__original\n.p2align 3\n.globl _value\n_value:.quad 7\n')
            rename=['-rename_section','__DATA','__original','__DATA','__const']
            align=['-sectalign','__DATA' if matching else '__DATA_CONST','__const','100']
            flags=['-data_const',*(align+rename if reverse else rename+align)]
            for ref,fresh in ((True,False),(False,False),(False,True)):
                image=self.link(arch,['data.o'],flags,ref=ref,fresh=fresh)
                self.assertIn(('__DATA','__const'),image.sections)
                # Inspect the encoded alignment, since page alignment alone
                # would conceal a selector that failed to match.
                record=next(at for name,at in chains.sections(image.data) if name=='__const')
                self.assertEqual(struct.unpack_from('<I',image.data,record+52)[0],8 if matching else 3)
                self.assertEqual(image.read(image.symbols['_value']),7)

if __name__=='__main__':
    try:unittest.main()
    finally:
        if os.environ.get('BALD_AUDIT_ROWS'):
            Path(os.environ['BALD_AUDIT_ROWS']).write_text(json.dumps(ROWS,indent=2)+'\n')
