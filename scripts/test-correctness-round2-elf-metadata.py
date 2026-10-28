#!/usr/bin/env python3
"""Pinned-reference witnesses for ELF debug ownership and metadata policy."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld
Audit.binary=Path(sys.argv.pop(1)).resolve()


class Repairs(Audit):
    def images(self, mode, objects, flags=(), success=True):
        result,reference=self.link(mode,objects,flags,output='reference',reference=True)
        self.assertEqual(result.returncode==0,success,result.stderr.decode(errors='replace'))
        candidate,_=self.compare(mode,objects,flags,success=success)
        return [reference,candidate] if success else []

    def test_F798_undefined_debug_relocations_ignore_addend(self):
        for target,ret,width in [('x86_64-linux-gnu','ret',8),('aarch64-linux-gnu','ret',8),('armv7-linux-gnueabi','bx lr',4),('i386-linux-gnu','ret',4),('riscv64-linux-gnu','ret',8),('riscv32-linux-gnu','ret',4),('loongarch64-linux-gnu','ret',8),('powerpc64le-linux-gnu','blr',8),('powerpc64-linux-gnu','blr',8),('powerpc-linux-gnu','blr',4),('sparcv9-linux-gnu','retl; nop',8)]:
            with self.subTest(target=target):
                directive='.quad' if width==8 else '.long'
                obj=self.obj('debug','.text\n.globl _start\n.weak wu\n_start: '+ret+'\n.globl abs\nabs=0x1234\n'+''.join('.section '+name+',"",'+('%' if target.startswith('arm') else '@')+'progbits\n'+directive+' u+4,wu+4,abs+2\n' for name in ['.debug_probe','.debug_ranges','.debug_line']),target)
                for mode in ['ld.lld']:
                    for output in self.images(mode,[obj],['-shared']):
                        decoded=elf(output)
                        for name,value in [('.debug_probe',0),('.debug_ranges',1),('.debug_line',0)]:
                            data=decoded['sections'][name][1]
                            self.assertEqual(struct.unpack(decoded['endian']+('3Q' if width==8 else '3I'),data),(value,value,0x1236))

    def test_F799_folded_code_loses_debug_ownership_except_line_tables(self):
        for target,ret,width in [('x86_64-linux-gnu','ret',8),('riscv64-linux-gnu','ret',8),('riscv32-linux-gnu','ret',4),('loongarch64-linux-gnu','ret',8),('powerpc64le-linux-gnu','blr',8),('powerpc64-linux-gnu','blr',8),('powerpc-linux-gnu','blr',4),('sparcv9-linux-gnu','retl; nop',8)]:
            with self.subTest(target=target):
                directive='.quad' if width==8 else '.long'
                obj=self.obj('fold','.section .text.keep,"ax",@progbits\n.globl keep\n.type keep,@function\nkeep: '+ret+'\n.section .text.fold,"ax",@progbits\n.globl fold\n.type fold,@function\nfold: '+ret+'\n'+''.join('.section '+name+',"",'+('%' if target.startswith('arm') else '@')+'progbits\n'+directive+' keep,fold\n' for name in ['.debug_probe','.debug_line']),target)
                for output in self.images('ld.lld',[obj],['-shared','--icf=all']):
                    decoded=elf(output);fmt=decoded['endian']+('2Q' if width==8 else '2I')
                    probe=struct.unpack(fmt,decoded['sections']['.debug_probe'][1]);line=struct.unpack(fmt,decoded['sections']['.debug_line'][1])
                    self.assertEqual(probe.count(0),1)
                    self.assertEqual(line[0],line[1]);self.assertNotEqual(line[0],0)

    def test_F807_no_interpreter_export_requests_create_dynamic_metadata(self):
        obj=self.obj('exports','.section .text.start,"ax"\n.globl _start\n_start: ret\n.section .text.exported,"ax"\n.globl exported\nexported: ret\n')
        for mode in ['bald','ld.lld']:
            for request in [['-E'],['--export-dynamic-symbol=exported']]:
                for output in self.images(mode,[obj],['--no-dynamic-linker','--gc-sections',*request]):
                    decoded=elf(output)
                    self.assertEqual('.dynamic' in decoded['sections'],mode=='bald')
                    self.assertFalse(any(p[0]==3 for p in decoded['programs']))
                    if mode=='bald':self.assertIn(' exported',self.checked(['readelf','--dyn-syms','--wide',output]).decode())

    def test_F856_malformed_attribute_containers_warn_or_skip(self):
        for target,name,typ,ret in [('armv7-linux-gnueabi','.ARM.attributes','0x70000003','bx lr'),('riscv64-linux-gnu','.riscv.attributes','0x70000003','ret')]:
            for payload in ['.quad 0','.byte 0x41\n.long 100']:
                obj=self.obj('badattr','.text\n.globl _start\n_start: '+ret+'\n.section '+name+',"",'+('%' if target.startswith('arm') else '@')+typ+'\n'+payload+'\n',target)
                self.images('ld.lld',[obj])
                self.images('ld.lld',[obj],['--fatal-warnings'],False)

    def test_F859_partial_links_discard_llvm_lto_sections(self):
        obj=self.obj('fat','.text\n.globl _start\n_start: ret\n.section .llvm.lto,"e",@0x6fff4c0c\n.byte 0x42,0x43,0xc0,0xde\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj],['-r']):self.assertEqual('.llvm.lto' in elf(output)['sections'],mode=='bald')

    def test_F862_nonalloc_link_order_follows_collected_owner(self):
        obj=self.obj('stack','.section .text.live,"ax",@progbits\n.globl live\nlive: nop\n.section .stack_sizes,"o",@progbits,.text.live,unique,0\n.quad live\n.byte 1\n.section .text.dead,"ax",@progbits\n.globl dead\ndead: nop\n.section .stack_sizes,"o",@progbits,.text.dead,unique,1\n.quad dead\n.byte 2\n.section .text.main,"ax",@progbits\n.globl _start\n_start: call live\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj],['--gc-sections']):self.assertEqual(len(elf(output)['sections']['.stack_sizes'][1]),9)

    def test_F868_anonymous_version_scope_is_per_file(self):
        obj=self.obj('version','.text\n.globl foo\nfoo: ret\n')
        a=self.root/'anonymous.map';a.write_text('{ global: foo; };')
        b=self.root/'named.map';b.write_text('V1 { global: foo; };')
        both=self.root/'both.map';both.write_text(a.read_text()+b.read_text())
        for mode in ['bald','ld.lld']:
            for maps in [[a,b],[b,a]]:self.images(mode,[obj],['-shared',*['--version-script='+str(p) for p in maps]],mode=='ld.lld')
            self.images(mode,[obj],['-shared','--version-script='+str(both)],False)

    def test_F873_start_lib_members_share_scan_rank(self):
        entry=self.obj('entry','.text\n.globl _start\n_start: call foo\n')
        bar=self.obj('bar','.text\n.globl bar\nbar: ret\n')
        foo=self.obj('foo','.text\n.globl foo\nfoo: call bar\nret\n')
        self.images('ld.lld',[],['--fatal-warnings','--warn-backrefs',entry,'--start-lib',bar,foo,'--end-lib'])
        self.images('ld.lld',[],['--fatal-warnings','--warn-backrefs',bar,entry,'--start-lib',foo,'--end-lib'])

    def test_F874_default_entry_extracts_archive_in_shared_or_scripted_lld(self):
        member=self.obj('entrymember','.text\n.globl _start\n_start: ret\n.data\n.globl marker\nmarker: .quad 7\n')
        archive=self.root/'entry.a';self.checked(['llvm-ar','rcs',archive,member])
        empty=self.obj('empty','')
        script=self.root/'layout.ld';script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } }')
        for mode in ['bald','ld.lld']:
            for flags in [['-shared'],['-T',script]]:
                for output in self.images(mode,[empty,archive],flags):
                    self.assertEqual(' marker' in self.checked(['nm',output]).decode(),mode=='ld.lld')

    def test_F875_readonly_copy_dynsym_uses_actual_output_section(self):
        libobj=self.obj('readonly','.section .rodata,"a"\n.globl v,alias\n.type v,@object\n.type alias,@object\n.size v,4\n.size alias,4\nv: alias: .long 1\n')
        r,lib=self.link('ld.lld',[libobj],['-shared'],output='provider.so',reference=True);self.assertEqual(r.returncode,0)
        obj=self.obj('client','.text\n.globl _start\n_start: movl v,%eax\nret\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj,lib]):
                decoded=elf(output);sym=decoded['sections']['.dynsym'];strings=decoded['sections']['.dynstr'][1]
                for at in range(0,len(sym[1]),24):
                    row=struct.unpack_from('<IBBHQQ',sym[1],at);name=strings[row[0]:].split(b'\0',1)[0]
                    if name in [b'v',b'alias']:
                        self.assertNotEqual(row[3],0)
                        sections=list(decoded['sections'])
                        actual=next(key for key,(header,_) in decoded['sections'].items() if header[3]<=row[4]<header[3]+header[5] and header[2]&2)
                        self.assertIn('rel.ro',actual)

    def test_F877_symver_definitions_are_not_reassigned_by_scripts(self):
        obj=self.obj('symver','.text\n.globl bar,zed\nbar: ret\nzed: ret\n.symver bar,foo@VER1\n.symver zed,foo@@VER2\n')
        script=self.root/'versions.map';script.write_text('VER1 { global: foo; local: *; }; VER2 { global: foo; }; VER3 { global: foo; };')
        self.images('ld.lld',[obj],['-shared','--fatal-warnings','--version-script='+str(script)])

    def test_F919_libc_atexit_is_retained_in_lld(self):
        obj=self.obj('atexit','.weak __start___libc_atexit\n.weak __stop___libc_atexit\n.text\n.globl _start\n_start: lea __start___libc_atexit(%rip),%rax\nlea __stop___libc_atexit(%rip),%rdx\nret\n.section __libc_atexit,"aw",@progbits\n.quad _start\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj],['--gc-sections']):self.assertEqual(len(elf(output)['sections']['__libc_atexit'][1]),8)

    def test_F865_ignore_address_equality_permits_protected_imports(self):
        for kind,body,request in [('object','.data\n.size foo,4\nfoo: .long 1','--ignore-data-address-equality'),('function','.text\nfoo: ret','--ignore-function-address-equality')]:
            provider=self.obj('protected','.globl foo\n.protected foo\n.type foo,@'+kind+'\n'+body+'\n')
            result,lib=self.link('ld.lld',[provider],['-shared'],output='provider.so',reference=True)
            self.assertEqual(result.returncode,0)
            obj=self.obj('protected-client','.text\n.globl _start\n_start: mov $foo,%eax\nret\n')
            self.images('ld.lld',[obj,lib],success=False)
            for output in self.images('ld.lld',[obj,lib],[request]):
                relocs=self.checked(['readelf','-rW',output]).decode()
                self.assertIn('COPY' if kind=='object' else 'JUMP_SLOT',relocs)

    def test_F876_defined_symbol_wrap_uses_import_or_undefined_wrapper(self):
        obj=self.obj('wrapped','.text\n.globl _start,bar\n_start: call bar\nret\nbar: ret\n')
        provider=self.obj('wrapper','.text\n.globl __wrap_bar\n__wrap_bar: ret\n')
        r,lib=self.link('ld.lld',[provider],['-shared'],output='wrapper.so',reference=True);self.assertEqual(r.returncode,0)
        for inputs,flags in [([obj,lib],[]),([obj],['-shared'])]:
            for output in self.images('ld.lld',inputs,[*flags,'--wrap=bar']):
                self.assertIn('__wrap_bar',self.checked(['readelf','-rW',output]).decode())
                dump=self.checked(['objdump','-d',output]).decode()
                self.assertIn('<__wrap_bar@plt>',dump)

    def test_F918_copy_alias_of_another_version_is_exported(self):
        obj=self.obj('versions','.data\n.globl foo1,foo3\n.type foo1,@object\n.type foo3,@object\n.size foo1,4\n.size foo3,4\n.symver foo1,foo@v1,remove\n.symver foo3,foo@@v3,remove\nfoo1: foo3: .long 1\n')
        script=self.root/'versions.map';script.write_text('v1 {}; v3 {};')
        r,lib=self.link('ld.lld',[obj],['-shared','--version-script='+str(script)],output='versions.so',reference=True);self.assertEqual(r.returncode,0,r.stderr)
        client=self.obj('version-client','.text\n.globl _start\n.symver foo,foo@v1\n_start: movl foo,%eax\nret\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[client,lib]):
                symbols=self.checked(['readelf','--dyn-syms','--wide',output]).decode()
                self.assertIn('foo@v1',symbols)
                self.assertEqual('foo@v3' in symbols,mode=='ld.lld')

    def test_F816_gnu_ifunc_records_follow_resolver_inputs(self):
        sources=[('ifunc','__attribute__((visibility("hidden"))) void *res_impl(void); static void *res(void){return res_impl();} int f(void) __attribute__((ifunc("res"))); void *addr_f(void){return (void*)f;} void *word_f=(void*)f;'),('resolver','int v=5; int *pv=&v; static int one(void){return 1;} static int two(void){return 2;} __attribute__((visibility("hidden"))) void *res_impl(void){return v==5?(void*)one:(void*)two;}')]
        objects=[]
        for name,source in sources:
            path=self.root/(name+'.c');path.write_text(source);obj=path.with_suffix('.o')
            self.checked(['gcc','-O2','-fPIC','-c',path,'-o',obj]);objects.append(obj)
        for mode in ['bald','ld.lld']:
            for extra in [[],['-z','nocombreloc']]:
                for output in self.images(mode,objects,['-shared',*extra]):
                    decoded=elf(output);data=b''.join(payload for name,(header,payload) in decoded['sections'].items() if header[1]==4 and header[2]&2 and name!='.rela.plt')
                    rows=[struct.unpack_from('<QQq',data,at) for at in range(0,len(data),24)]
                    syms=decoded['sections']['.dynsym'][1]
                    is_ifunc=lambda row:(syms[(row[1]>>32)*24+4]&15)==10 and struct.unpack_from('<H',syms,(row[1]>>32)*24+6)[0]!=0
                    if mode=='bald':
                        flags=list(map(is_ifunc,rows));self.assertTrue(any(flags));
                        if not extra:self.assertEqual(flags,sorted(flags),(str(output),extra))
                        if not extra:
                            result=self.tool(['python3','-c','import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); assert lib.f()==1',output])
                            self.assertEqual(result.returncode,0,(str(output),extra,result.stderr.decode()))
                    elif not extra:
                        key=lambda row:(0 if row[1]&0xffffffff==8 else 1,row[1]>>32,row[0])
                        self.assertEqual(list(map(key,rows)),sorted(map(key,rows)))

    def test_F817_igot_irelative_is_after_symbolic_words(self):
        for target,ret,call,directive,prefix in [('armv7-linux-gnueabi','bx lr','bl','.long','%'),('powerpc64le-linux-gnu','blr','bl','.quad','@'),('powerpc-linux-gnu','blr','bl','.long','@'),('loongarch64-linux-gnu','ret','bl','.quad','@')]:
            with self.subTest(target=target):
                source=('.abiversion 2\n' if target.startswith('powerpc64le') else '')+'.text\n.globl _start,h,exported\n.hidden h\n.type h,'+prefix+'gnu_indirect_function\n_start: '+call+' h\nnop\n'+ret+'\nh: '+ret+'\n.data\n.type exported,'+prefix+'object\n.size exported,8\nexported: '+directive+' 5\n'+directive+' exported\n'
                obj=self.obj('irelative',source,target)
                for output in self.images('ld.lld',[obj],['-shared','-z','notext']):
                    decoded=elf(output);name='.rela.dyn' if '.rela.dyn' in decoded['sections'] else '.rel.dyn'
                    text=self.checked(['llvm-readelf','-r',output]).decode();lines=[line for line in text.splitlines() if 'R_' in line]
                    self.assertGreaterEqual(len(lines),2,text)
                    self.assertIn('IREL',lines[-1],text)
                    self.assertFalse(any('IREL' in line for line in lines[:-1]),text)

    def test_F915_chroot_absolute_script_input_without_suffix(self):
        obj=self.obj('chroot','.text\n.globl _start\n_start: ret\n')
        directory=self.root/'jail';directory.mkdir();(directory/'chroot.o').write_bytes(obj.read_bytes());(directory/'scr').write_text('INPUT(/chroot.o)')
        for driver,flags in [(reference_lld('ld.lld'),[]),(self.root/'ld.lld',['--no-fork','--threads=1']),(self.root/'ld.lld',['--no-fork','--threads=1','--incremental'])]:
            result=self.tool([driver,*flags,'--chroot',directory,'/scr','-o','relative-out'])
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.assertIn('.text',elf(self.root/'relative-out')['sections'])

    def test_F920_arm_exidx_exact_script_rule_uses_synthetic_table(self):
        obj=self.obj('exidx','.syntax unified\n.section .text.a,"ax",%progbits\n.globl _start\n.type _start,%function\n_start: .fnstart\nbx lr\n.cantunwind\n.fnend\n','armv7a-none-eabi')
        script=self.root/'arm.ld';script.write_text('SECTIONS { .text : { *(.text*) } .exceptions : { __exidx_start = .; *(.ARM.exidx); __exidx_end = .; } }')
        for output in self.images('ld.lld',[obj],['-T',script]):
            decoded=elf(output);self.assertEqual(decoded['sections']['.exceptions'][0][1],0x70000001)
            self.assertGreater(len(decoded['sections']['.exceptions'][1]),0)
            self.assertNotIn('.ARM.exidx',decoded['sections'])

    def test_F921_missing_output_parent_does_not_get_created_by_cache(self):
        obj=self.obj('no-parent','.text\n.globl _start\n_start: ret\n')
        for mode in ['bald','ld.lld']:
            for reference,warm in [(True,False),(False,False),(False,True)]:
                with self.subTest(mode=mode,reference=reference,warm=warm):
                    result,_=self.link(mode,[obj],output='missing/child/out',reference=reference,warm=warm)
                    self.assertNotEqual(result.returncode,0)
                    self.assertFalse((self.root/'missing').exists())


if __name__=='__main__':unittest.main()
