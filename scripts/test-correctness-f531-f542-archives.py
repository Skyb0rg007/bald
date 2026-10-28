#!/usr/bin/env python3
"""Native archive/COMMON load-order regressions against GNU and pinned LLD."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class ArchiveCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='bald-f531-');self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        for name in ['ld','ld.lld']:(self.root/name).symlink_to(BINARY)
        self.env=dict(os.environ,BALD_CACHE='0',RAYON_NUM_THREADS='4')
    def command(self,args,success=True):
        result=subprocess.run(list(map(str,args)),cwd=self.root,env=self.env,capture_output=True,text=True,timeout=90)
        self.assertEqual(result.returncode==0,success,(args,result.stderr));return result
    def obj(self,name,source):
        path=self.root/(name+'.s');path.write_text(source+'\n.section .note.GNU-stack,"",@progbits\n');out=path.with_suffix('.o');self.command(['clang-18','-c',path,'-o',out]);return out
    def archive(self,name,objects):
        path=self.root/(name+'.a');path.unlink(missing_ok=True);self.command(['llvm-ar','rcs',path,*objects]);return path
    def link(self,objects,flags=(),reference=False,lld=False):
        tool=(reference_lld('ld.lld') if lld else '/usr/bin/ld.bfd') if reference else self.root/('ld.lld' if lld else 'ld')
        path=self.root/('ref' if reference else 'out');self.command([tool,*flags,*objects,'-o',path]);return path
    def execute(self,path,value):
        result=subprocess.run([path],cwd=self.root,env=self.env,capture_output=True,timeout=10);self.assertEqual(result.returncode,value,result.stderr)
    def test_f531_weak_winner_uses_native_load_time(self):
        main=self.obj('main','.text\n.globl _start\n.weak s2\n_start:mov s2(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        x=self.obj('x','.data\n.weak s2\ns2:.quad 42\n.quad s1\n')
        y=self.obj('y','.data\n.globl s1\ns1:.quad 11\n.weak s2\ns2:.quad 12\n');archive=self.archive('y',[y])
        for lld in [False,True]:
            for reference in [False,True]:
                options=[main,*([] if lld else ['--start-group']),archive,x,*([] if lld else ['--end-group'])]
                self.execute(self.link(options,reference=reference,lld=lld),42)
                self.execute(self.link([main,x,archive],reference=reference,lld=lld),42)
                early=self.obj('early','.data\n.quad s1\n')
                self.execute(self.link([main,early,archive,x],reference=reference,lld=lld),12)
        for reference in [False,True]:
            self.execute(self.link([main,'--start-lib',y,'--end-lib',x],reference=reference,lld=True),42)
        self.env['BALD_CACHE']=str(self.root/'cache')
        options=[main,'--start-group',archive,x,'--end-group']
        self.execute(self.link(options),42);self.execute(self.link(options),42)
        self.obj('x','.data\n.weak s2\ns2:.quad 43\n.quad s1\n')
        self.execute(self.link(options),43)
    def test_f531_comdat_ownership_follows_delayed_extraction(self):
        main=self.obj('main','.text\n.globl _start\n.weak g,gd\n_start:call g\nimul $10,%eax,%edi\nadd gd(%rip),%edi\nmov $60,%eax\nsyscall\n')
        def member(name,value):
            code='.section .text.g,"axG",@progbits,grp,comdat\n.globl g\ng:'
            if value==2:code+='call need1\n'
            code+='mov $'+str(value)+',%eax\nret\n.section .data.gd,"awG",@progbits,grp,comdat\n.globl gd\ngd:.long '+str(value*11)+'\n'
            if value==1:code+='.text\n.globl need1\nneed1:ret\n'
            return self.obj(name,code)
        first=member('first',1);second=member('second',2);archive=self.archive('first',[first])
        for lld in [False,True]:
            for reference in [False,True]:
                options=[main,*([] if lld else ['--start-group']),archive,second,*([] if lld else ['--end-group'])]
                self.execute(self.link(options,reference=reference,lld=lld),42)
        self.env['BALD_CACHE']=str(self.root/'comdat-cache')
        options=[main,'--start-group',archive,second,'--end-group']
        self.execute(self.link(options),42);self.execute(self.link(options),42)
    def test_f531_archive_only_comdat_winner_uses_extraction_order(self):
        main=self.obj('main','.text\n.globl _start\n.weak g,gd\n_start:call needB\ncall g\nimul $10,%eax,%edi\nadd gd(%rip),%edi\nmov $60,%eax\nsyscall\n')
        def body(value,helper):
            return '.section .text.g,"axG",@progbits,grp,comdat\n.globl g\ng:'+('call needA\n' if value==2 else '')+'mov $'+str(value)+',%eax\nret\n.section .data.gd,"awG",@progbits,grp,comdat\n.globl gd\ngd:.long '+str(value*11)+'\n.text\n.globl '+helper+'\n'+helper+':ret\n'
        first=self.obj('first',body(1,'needA'));second=self.obj('second',body(2,'needB'))
        a=self.archive('first',[first]);b=self.archive('second',[second])
        for lld in [False,True]:
            for reference in [False,True]:
                options=[main,*([] if lld else ['--start-group']),a,b,*([] if lld else ['--end-group'])]
                self.execute(self.link(options,reference=reference,lld=lld),42)
    def test_f534_plain_strong_archive_dso_orders_and_cache(self):
        main=self.obj('plain-main','.text\n.globl _start\n_start:call local_value\nmov %eax,%r12d\ncall shared_value@PLT\nadd %r12d,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        member_source='.text\n.globl local_value\n.type local_value,@function\nlocal_value:mov ${},%eax\nret\n'
        flags=['--as-needed','-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',self.root]
        for shadow in [False,True]:
            member=self.obj('plain-member',member_source.format(20))
            archive=self.archive('plain',[member])
            provider=self.obj('plain-dso','.text\n.globl shared_value\n.type shared_value,@function\nshared_value:mov $22,%eax\nret\n'+('.globl local_value\nlocal_value:mov $99,%eax\nret\n' if shadow else ''))
            dso=self.root/'libplain.so';self.command(['/usr/bin/ld.bfd','-shared','-soname','libplain.so',provider,'-o',dso])
            for lld in [False,True]:
                for inputs in [[main,archive,dso],[main,dso,archive],[main,'--start-group',archive,dso,'--end-group']]:
                    reference=self.link(inputs,flags,True,lld)
                    expected=subprocess.run([reference],cwd=self.root,env=self.env).returncode
                    output=self.link(inputs,flags,False,lld)
                    self.execute(output,expected)
                    self.assertIn('libplain.so',self.command(['readelf','-dW',output]).stdout)
            self.env['BALD_CACHE']=str(self.root/'plain-cache')
            self.execute(self.link([main,archive,dso],flags),42)
            self.execute(self.link([main,archive,dso],flags),42)
            self.obj('plain-member',member_source.format(21));self.archive('plain',[member])
            self.execute(self.link([main,archive,dso],flags),43)
            self.env['BALD_CACHE']='0'

    def test_f534_plain_backward_archive_demands_keep_ordered_path(self):
        flags=['--as-needed','-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',self.root]
        for shape in ['later-archive','later-object']:
            main=self.obj('back-main','.text\n.globl _start\n_start:call helper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
            leaf=self.obj('back-leaf','.text\n.globl leaf\nleaf:call get@PLT\nret\n')
            first=self.archive('back-first',[leaf])
            provider=self.obj('back-dso','.text\n.globl get\nget:mov $42,%eax\nret\n')
            dso=self.root/'libback.so';self.command(['/usr/bin/ld.bfd','-shared','-soname','libback.so',provider,'-o',dso])
            helper=self.obj('back-helper','.text\n.globl helper\nhelper:jmp leaf\n')
            tail=[self.archive('back-tail',[helper]) if shape=='later-archive' else helper]
            for grouped in [False,True]:
                inputs=[main,*(['--start-group'] if grouped else []),first,dso,*tail,*(['--end-group'] if grouped else [])]
                reference=self.command(['/usr/bin/ld.bfd',*flags,*inputs,'-o',self.root/'back-ref'],grouped)
                self.assertEqual(reference.returncode==0,grouped)
                self.command([self.root/'ld',*flags,*inputs,'-o',self.root/'back-out'],grouped)
                if grouped:self.execute(self.root/'back-out',42)

    def test_f542_insert_scripts_apply_to_combined_explicit_layout(self):
        obj=self.obj('sections','.text\n.globl _start\n_start:ret\n.data\n.byte 2\n')
        full=self.root/'full.ld';full.write_text('SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } }')
        insert=self.root/'insert.ld';insert.write_text('SECTIONS { .foo : { BYTE(1) } } INSERT AFTER .text;')
        for flags in [['-T',full,'-T',insert],['-T',insert,'-T',full],['-T',full,obj,insert],['-T',insert,obj,full]]:
            for reference in [False,True]:
                output=self.link([obj] if obj not in flags else [],flags,reference,lld=True)
                sections=elf(output)['sections']
                self.assertEqual([sections[n][0][3] for n in ['.text','.foo','.data']],[0x100000,0x100001,0x100002])
                self.assertEqual([sections[n][1] for n in ['.text','.foo','.data']],[b'\xc3',b'\x01',b'\x02'])
                tool='/usr/bin/ld.bfd' if reference else self.root/'ld'
                rejected=flags[1] == full
                result=self.command([tool,*flags,*([obj] if obj not in flags else []),'-o',self.root/'bad'],not rejected)
                if rejected:self.assertIn('.text not found for insert',result.stderr)
    def test_f534_later_native_weak_replaces_dynamic_common(self):
        main=self.obj('main','.text\n.globl _start\n.weak s1\n_start:call helper\nmov s1(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        common=self.obj('common','.comm s1,8,8\n')
        weak=self.obj('weak','.section .data.weak,"aw",@progbits\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n.text\n.globl helper\nhelper:ret\n')
        libobj=self.obj('library','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 1\n')
        path=self.link([libobj],['-shared','-soname','libtarget.so'],True);library=self.root/'libtarget.so';library.write_bytes(path.read_bytes())
        archive=self.archive('weak',[weak])
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        for lld in [False,True]:
            for reference in [False,True]:
                for member in [weak,archive]:
                    for options in [[library,common,member],[common,library,member]]:
                        for gc in [[],['--gc-sections'],['--as-needed']]:
                            expected=0 if lld or '--as-needed' in gc and options[0] == library else 42
                            with self.subTest(lld=lld,reference=reference,member=member.name,order=[p.name for p in options],gc=gc):
                                self.execute(self.link([main,*options],[*flags,*gc],reference,lld),expected)
                    self.execute(self.link([main,common,member],[],reference,lld),0)
        discard=self.root/'discard.ld';discard.write_text('SECTIONS { /DISCARD/ : { *(.data.weak) } } INSERT BEFORE .text;')
        for reference in [False,True]:
            tool='/usr/bin/ld.bfd' if reference else self.root/'ld'
            result=self.command([tool,*flags,'-T',discard,main,library,common,weak,'-o',self.root/'discarded'],False)
            self.assertIn('discarded',result.stderr)
        self.env['BALD_CACHE']=str(self.root/'weak-cache')
        for iteration in range(2):
            self.execute(self.link([main,library,common,archive],flags),42)
    def test_f534_weak_archive_reloaded_after_later_dso(self):
        main=self.obj('main','.text\n.globl _start\n.weak s1\n_start:mov s1(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        common=self.obj('common','.comm s1,8,8\n')
        weak=self.obj('weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n.text\n.globl helper\nhelper:ret\n')
        archive=self.archive('weak',[weak]);trigger=self.obj('trigger','.data\n.globl trigger\ntrigger:.quad helper\n')
        libobj=self.obj('library','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 1\n')
        path=self.link([libobj],['-shared','-soname','libtarget.so'],True);library=self.root/'libtarget.so';library.write_bytes(path.read_bytes())
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        options=[main,common,'--start-group',archive,library,trigger,'--end-group']
        for reference in [False,True]:
            self.execute(self.link(options,flags,reference),42)
            self.execute(self.link(options,[*flags,'--gc-sections'],reference),42)
            output=self.link(options,[*flags,'--as-needed'],reference);self.execute(output,42)
            self.assertIn('libtarget.so',self.command(['readelf','-dW',output]).stdout)
            self.execute(self.link([main,trigger,archive,library,common],flags,reference),0)
            self.execute(self.link([main,common,'--start-group',archive,trigger,'--end-group'],[],reference),0)
        # Cross the parser/GC pipeline threshold: its slots use raw input
        # indices, so dependency-order remapping must happen after precompute.
        padding=self.obj('padding','.section .padding,"",@progbits\n.skip 9437184\n')
        large=self.archive('large',[weak,padding]);large_options=[large if p == archive else p for p in options]
        self.env['RAYON_NUM_THREADS']='8'
        self.execute(self.link(large_options,[*flags,'--gc-sections','--threads=8']),42)
        self.env['RAYON_NUM_THREADS']='4'
        self.env['BALD_CACHE']=str(self.root/'delayed-weak-cache')
        for iteration in range(2):self.execute(self.link(options,flags),42)
        self.obj('trigger','.data\n.globl trigger\ntrigger:.quad helper\n.quad 7\n')
        self.execute(self.link(options,flags),42)
    def test_f534_lazy_common_keeps_the_dso_and_weak_load_moments(self):
        main=self.obj('main','.text\n.globl _start\n.weak s1\n_start:call helperC\nmov s1(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        common=self.obj('common','.comm s1,8,8\n.text\n.globl helperC\nhelperC:ret\n');commons=self.archive('commons',[common])
        weak=self.obj('weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n.text\n.globl helperW\nhelperW:ret\n');weaks=self.archive('weaks',[weak])
        trigger=self.obj('trigger','.data\n.globl trigger\ntrigger:.quad helperW\n')
        libobj=self.obj('library','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 1\n')
        path=self.link([libobj],['-shared','-soname','libtarget.so'],True);library=self.root/'libtarget.so';library.write_bytes(path.read_bytes())
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        options=[main,'--start-group',commons,weaks,library,trigger,'--end-group']
        for reference in [False,True]:
            for extra in [[],['--gc-sections'],['--as-needed']]:
                output=self.link(options,[*flags,*extra],reference);self.execute(output,42)
                self.assertIn('libtarget.so',self.command(['readelf','-dW',output]).stdout)
            self.execute(self.link([main,'--start-group',commons,weaks,trigger,'--end-group'],[],reference),0)
        self.env['BALD_CACHE']=str(self.root/'lazy-common-cache')
        for iteration in range(2):self.execute(self.link(options,flags),42)
        self.obj('trigger','.data\n.globl trigger\ntrigger:.quad helperW\n.quad 9\n')
        self.execute(self.link(options,flags),42)
    def test_f534_nobits_and_weak_dsos_allow_common_archive_upgrade(self):
        main=self.obj('main','.text\n.globl _start\n.weak s1\n_start:mov s1(%rip),%rdi\nmov $60,%eax\nsyscall\n')
        common=self.obj('common','.comm s1,8,8\n')
        provider=self.obj('provider','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 21\n');archive=self.archive('provider',[provider])
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        for kind,source,expected in [('nobits','.comm s1,8,8\n',21),('weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 22\n',21),('initialized','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 1\n',1)]:
            libobj=self.obj('library',source);path=self.link([libobj],['-shared','-soname','libtarget.so'],True);library=self.root/'libtarget.so';library.write_bytes(path.read_bytes())
            for inputs in [[library,common,archive],[common,library,archive]]:
                for reference in [False,True]:
                    image=self.link([main,*inputs],flags,reference);self.execute(image,expected)
                    self.command(['llvm-readobj','--symbols','--relocations',image])
            # LLD's separate COMMON policy keeps regular storage.
            for reference in [False,True]:self.execute(self.link([main,library,common,archive],flags,reference,True),0)
if __name__=='__main__':unittest.main()
