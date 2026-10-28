#!/usr/bin/env python3
"""LLD ELF policy/metadata proofs; GNU and ELFv2 behavior are controls."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class ElfCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='bald-f586-elf-');self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='1')
    def run_cmd(self,args,success=True):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.last_stderr=result.stderr
        self.assertEqual(result.returncode==0,success,(args,result.stderr));self.assertNotIn('panicked at',result.stderr);return result
    def obj(self,name,text,assembly=False,triple=None):
        source=self.root/(name+('.s' if assembly else '.c'));source.write_text(text)
        out=source.with_suffix('.o')
        self.run_cmd(['clang-18',*(['--target='+triple] if triple else []),'-c','-fPIC',source,'-o',out]);return out
    def link(self,objects,flags=(),reference=False,lld=True,success=True):
        output=self.root/('ref' if reference else 'out')
        tool=(reference_lld('ld.lld') if lld else '/usr/bin/ld.bfd') if reference else self.root/('ld.lld' if lld else 'ld')
        self.run_cmd([tool,*flags,*objects,'-o',output],success);return output
    def sections(self,path):
        return self.run_cmd(['readelf','-SW',path]).stdout
    def test_f586_unique_includes_lld_builtin_names_but_respects_script(self):
        objects=[self.obj(name,f'.text\n.globl {name}\n{name}:ret\n.data\n.quad 1\n.section .rodata,"a"\n.quad 2\n.section .note.GNU-stack,"",@progbits\n',True) for name in ['a','b']]
        for mode in ['-r','-shared']:
            for reference in [False,True]:
                output=self.link(objects,[mode,'--unique'],reference)
                for name in ['.text','.data','.rodata']:
                    self.assertEqual(len(re.findall(r'\]\s+'+re.escape(name)+r'\s',self.sections(output))),2)
        (self.root/'script.ld').write_text('SECTIONS { .text : { *(.text) } }')
        for reference in [False,True]:
            output=self.link(objects,['-r','--unique','-T','script.ld'],reference)
            self.assertEqual(len(re.findall(r'\]\s+\.text\s',self.sections(output))),1)
            self.link(objects,['-r','--unique=.text'],reference,success=False)
        for reference in [False,True]:
            self.link(objects,['-r','--unique=.text'],reference,lld=False)
    def test_f587_nmagic_lld_permissions_and_unloaded_headers(self):
        obj=self.obj('nmagic','.text\n.globl _start\n_start: mov $60,%eax\nmov $42,%edi\nsyscall\n.section .rodata,"a"\n.quad 3\n.data\n.quad 7\n.bss\n.space 16\n.section .note.GNU-stack,"",@progbits\n',True)
        (self.root/'nmagic.ld').write_text('SECTIONS { . = 0x200000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } .bss : { *(.bss) } }')
        def loads(path):
            raw=path.read_bytes();offset=struct.unpack_from('<Q',raw,32)[0];size,count=struct.unpack_from('<HH',raw,54)
            end=offset+size*count
            rows=[struct.unpack_from('<IIQQQQQQ',raw,offset+i*size) for i in range(count)]
            return end,[row for row in rows if row[0]==1]
        for script in [[],['-T','nmagic.ld']]:
            for option in ['-n','--nmagic']:
                for reference in [False,True]:
                    output=self.link([obj],[option,*script],reference)
                    headers,segments=loads(output)
                    self.assertEqual({row[1] for row in segments},{4,5,6})
                    self.assertEqual(len(segments),3)
                    self.assertTrue(all(row[2]>=headers for row in segments))
                    self.assertTrue(all(row[7]<4096 for row in segments))
                    self.assertIn(b'\xb8\x3c\0\0\0',elf(output)['sections']['.text'][1])
                    self.assertEqual(elf(output)['sections']['.data'][1],struct.pack('<Q',7))
        for reference in [False,True]:
            _,segments=loads(self.link([obj],['-n','--no-rosegment'],reference))
            self.assertEqual({row[1] for row in segments},{5,6})
            _,segments=loads(self.link([obj],['-n'],reference,lld=False))
            self.assertEqual([row[1] for row in segments],[7])
    def test_f589_dynamic_list_symbolic_precedes_tls_and_weak_exemptions(self):
        a=self.obj('a','__thread int tv; __attribute__((weak)) int wd; __attribute__((weak)) int wfn(void){return 1;} int ext_fn(void); int use(void){return tv+wd+wfn()+ext_fn();}')
        b=self.obj('b','int ext_fn(void){return 2;}')
        (self.root/'dynamic.list').write_text('{ ext_fn; };')
        for kind in ['-Bsymbolic-functions','-Bsymbolic-non-weak','-Bsymbolic-non-weak-functions']:
            for reference in [False,True]:
                output=self.link([a,b],['-shared','--dynamic-list=dynamic.list',kind],reference)
                relocations=self.run_cmd(['readelf','-rW',output]).stdout
                self.assertNotRegex(relocations,r'\b(tv|wd|wfn)\b')
                self.assertIn('ext_fn',relocations)
    def test_f590_percent_escapes_are_decoded_without_losing_bytes(self):
        obj=self.obj('a','int a;')
        for text,expected in [('%7B%22a%22%3A1%7D',b'{"a":1}'),('%ff%00A',b'\xff\0A'),('plain+text',b'plain+text')]:
            for reference in [False,True]:
                output=self.link([obj],['-shared','--package-metadata='+text],reference)
                data=elf(output)['sections']['.note.package'][1]
                self.assertEqual(data[12:16],b'FDO\0');self.assertEqual(data[16:16+len(expected)+1],expected+b'\0')
        for text in ['%','%2','%zz']:
            for reference in [False,True]:self.link([obj],['-shared','--package-metadata='+text],reference,success=False)
    def test_f591_final_execstack_note_requires_explicit_permission(self):
        obj=self.obj('stack','.text\n.globl _start\n_start:ret\n.section .note.GNU-stack,"x",@progbits\n',True)
        for reference in [False,True]:
            for mode in [[],['-shared'],['-pie'],['-z','noexecstack']]:
                self.link([obj],mode,reference,success=False)
            for mode in [['-r'],['-z','execstack']]:self.link([obj],mode,reference)
            output=self.link([obj],[],reference,lld=False)
            self.assertRegex(self.run_cmd(['readelf','-lW',output]).stdout,r'GNU_STACK.*RWE')
    def test_f592_only_the_final_excluded_definition_is_hidden(self):
        main=self.obj('main','int helper(void); int shared_fn(void){return 42;} int api(void){return helper();}')
        for declaration in ['__attribute__((weak)) int shared_fn(void){return 1;}','__attribute__((common)) int shared_fn;']:
            member=self.obj('member',declaration+' int helper(void){return 2;}')
            library=self.root/'libmember.a';library.unlink(missing_ok=True);self.run_cmd(['llvm-ar','rcs',library,member])
            for reference in [False,True]:
                output=self.link([main,library],['-shared','--exclude-libs=ALL'],reference)
                self.assertRegex(self.run_cmd(['readelf','--dyn-syms','-W',output]).stdout,r'\bshared_fn\b')
                partial=self.link([main,library],['-r','--exclude-libs=ALL'],reference)
                symbols=self.run_cmd(['readelf','-sW',partial]).stdout
                self.assertRegex(symbols,r'GLOBAL\s+DEFAULT\s+\S+\s+helper')
    def test_f592_larger_external_common_owns_its_visibility(self):
        main=self.obj('outside','int helper(void); __attribute__((common)) int shared_var[8]; int api(void){return helper();}')
        member=self.obj('small','__attribute__((common)) int shared_var[1]; int helper(void){return 2;}')
        library=self.root/'libsmall.a';self.run_cmd(['llvm-ar','rcs',library,member])
        for reference in [False,True]:
            output=self.link([main,library],['-shared','--exclude-libs=ALL'],reference)
            self.assertRegex(self.run_cmd(['readelf','--dyn-syms','-W',output]).stdout,r'\bshared_var\b')
    def test_f595_elfv1_inline_plt_refuses_a_pointer_sized_descriptor(self):
        text='.abiversion 1\n.text\n.globl _start\n_start:addis 12,2,0\n.reloc _start+2,R_PPC64_ADDR16_HA,callee\nblr\n.section .opd,"aw",@progbits\n.p2align 3\n.globl callee\n.type callee,@function\ncallee:.quad .callee,0,0\n.text\n.callee:blr\n'
        obj=self.obj('ppc',text,True,'powerpc64-linux-gnu')
        raw=bytearray(obj.read_bytes());shoff=struct.unpack_from('>Q',raw,40)[0];size,count=struct.unpack_from('>HH',raw,58)
        changed=0
        for i in range(count):
            at=shoff+i*size;kind=struct.unpack_from('>I',raw,at+4)[0]
            if kind!=4:continue
            offset,length=struct.unpack_from('>QQ',raw,at+24)
            for at in range(offset,offset+length,24):
                info=struct.unpack_from('>Q',raw,at+8)[0]
                if info&0xffffffff==6:struct.pack_into('>Q',raw,at+8,(info&~0xffffffff)|31);changed+=1
        self.assertEqual(changed,1);obj.write_bytes(raw)
        self.link([obj],['-static'],success=False)
        self.assertIn('ELFv1 inline PLT descriptor',self.last_stderr)
        self.link([obj],['-r'])
if __name__=='__main__':unittest.main()
