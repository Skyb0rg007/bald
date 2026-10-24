#!/usr/bin/env python3
"""F184–F196 selected explicit-format, binning and dynamic-binding audits."""
from pathlib import Path
import struct
import sys
import unittest
import zlib
from correctness_elf_support import Elf
from correctness_audit_support import AuditBase
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('ld.lld'))

class Audit(AuditBase):
    bald = BALD
    lld = LLD

    def test_f185_canonical_compressed_names(self):
        for count in [247, 248, 249, 250, 251, 253, 254, 255, 256, 257, 8193]:
            obj = self.source('debug.s', '.text\n.globl _start\n_start:ret\n'
                '.section .debug_line,"",@progbits\n.rept 128\n.asciz "source-path-contents-source-path-contents"\n.endr\n' +
                ''.join(f'.section .filler{i},"a",@progbits\n.byte 1\n' for i in range(count)))
            compressed = self.root/'compressed.o'
            self.run_tool(['objcopy', '--compress-debug-sections=zlib-gnu', obj, compressed])
            self.assertIn('.zdebug_line', Elf(compressed).sections)
            for rule in ['.selected : { *(.debug_line) }', '/DISCARD/ : { *(.debug_line) }']:
                script = self.root/'debug.ld'
                script.write_text('SECTIONS { .text 0x400000 : { *(.text) } '+rule+' }')
                expected = None
                for input_obj in [obj, compressed]:
                    for threads in [1, 4]:
                        out, _ = self.link('bald-gnu', [input_obj], ['-T',script,f'--threads={threads}'])
                        image = Elf(out)
                        contents = image.section_bytes(image.sections['.selected']) if '.selected' in image.sections else None
                        if expected is None and input_obj == obj:
                            expected = contents
                        self.assertEqual(contents, expected)
                        self.assertNotIn('.zdebug_line', image.sections)
                for driver in ['gnu', 'lld']:
                    # GNU matches decompressed names; pinned LLD matches raw
                    # legacy names. Compare each reference's explicit selector.
                    script.write_text('SECTIONS { .text 0x400000 : { *(.text) } '+(rule.replace('.debug_line','.zdebug_line') if driver=='lld' else rule)+' }')
                    out, _ = self.link(driver, [compressed], ['-T', script])
                    image = Elf(out)
                    actual=image.section_bytes(image.sections['.selected']) if '.selected' in image.sections else None
                    if actual and actual.startswith(b'ZLIB'):
                        self.assertEqual(int.from_bytes(actual[4:12],'big'),len(expected))
                        actual=zlib.decompress(actual[12:])
                    self.assertEqual(actual, expected, (driver,count,rule))

    def test_f186_unique_across_binning_boundaries(self):
        payloads = [self.source(f'p{i}.s', '.section .payload,"a",@progbits\n'
                    f'.globl value{i}\nvalue{i}: .byte {i+1}\n.section .empty,"a",@progbits\n') for i in range(3)]
        base=self.source('base.s','.text\n.globl _start\n_start:ret\n')
        overhead=Elf(base).shnum+sum(Elf(p).shnum for p in payloads)
        for total in [8191,8192,8193,16384]:
            count=total-overhead
            filler = self.source('filler.s', '.text\n.globl _start\n_start:ret\n' +
                ''.join(f'.section .filler{i},"a",@progbits\n.byte 0\n' for i in range(count)))
            self.assertEqual(Elf(filler).shnum+sum(Elf(p).shnum for p in payloads),total)
            for unique in [[], ['--unique'], ['--unique=.payload'], ['--unique=.pay*']]:
                partitions = []
                for driver, threads in [('gnu',None), ('bald-gnu',1), ('bald-gnu',4)]:
                    out, _ = self.link(driver, [filler,*payloads], [*unique, *([f'--threads={threads}'] if threads else [])])
                    image = Elf(out)
                    symbols = image.symbols()
                    parts = [symbols[f'value{i}'][4] for i in range(3)]
                    # Compare equality partitions, not unstable numeric section IDs.
                    partitions.append([[parts[i]==parts[j] for j in range(3)] for i in range(3)])
                    for i in range(3):
                        self.assertEqual(image.bytes_at(symbols[f'value{i}'][0],1), bytes([i+1]))
                self.assertEqual(partitions[0],partitions[1])
                self.assertEqual(partitions[1],partitions[2])

    def test_f191_unique_loader_binding(self):
        import json
        version=self.root/'localize.map'
        version.write_text('{ global: get*; local: value; };')
        for visibility in ['', '.hidden value\n', '.protected value\n']:
            for policy in [[], ['-Bsymbolic'],['-Bsymbolic-functions'],['--version-script='+str(version)],[]]:
                observed = {}
                for driver in ['gnu','bald-gnu','lld','bald-lld']:
                    paths=[]
                    metadata=[]
                    for i in range(2):
                        obj=self.source(f'unique{i}.s', '.data\n.globl value\n.type value,@gnu_unique_object\n'
                            +visibility+'.size value,8\nvalue:.quad 7\n.text\n'
                            +f'.globl get{i}\nget{i}:mov value@GOTPCREL(%rip),%rax;ret\n')
                        out,_=(self.retained if driver.startswith('bald') else self.link)(driver,[obj],['-shared','-z','noexecstack',*policy],output=self.root/f'{driver}-{i}.so')
                        paths.append(str(out))
                        sym=Elf(out).symbols(True).get('value')
                        metadata.append(None if sym is None else (sym[2],sym[3],sym[5]))
                    probe='import ctypes,json,sys; a=ctypes.CDLL(sys.argv[1]); b=ctypes.CDLL(sys.argv[2]); a.get0.restype=b.get1.restype=ctypes.c_void_p; print(json.dumps(a.get0()==b.get1()))'
                    r=self.run_tool([sys.executable,'-c',probe,*paths])
                    observed[driver]=(metadata,json.loads(r.stdout))
                self.assertEqual(observed['gnu'],observed['bald-gnu'])
                self.assertEqual(observed['lld'],observed['bald-lld'])

    def test_f192_copy_storage_intervals(self):
        for interior in [0,4,8]:
            for protected in [False,True]:
                provider=self.source('provider.s', '.data\n.globl storage,alias\n.type storage,@object\n'
                    '.size storage,16\nstorage:.long 11,22,33,44\n'
                    +f'.set alias,storage+{interior}\n.type alias,@object\n.size alias,4\n'
                    +('.protected alias\n' if protected else '')+
                    '.text\n.globl get_alias\nget_alias:mov alias@GOTPCREL(%rip),%rax;ret\n')
                user=self.source('copy.s', '.text\n.globl _start\n_start:call get_alias@PLT\n'
                    'lea storage(%rip),%rcx\n'+f'add ${interior},%rcx\n'
                    +('cmpq %rcx,%rax;setne %dil\n' if not protected else
                      'cmpq %rcx,%rax;sete %dil\n')+
                    'movzbl %dil,%edi\nmov $60,%eax\nsyscall\n.data\n.quad storage\n')
                for personality in ['gnu','lld']:
                    for driver in [personality,'bald-'+personality]:
                        with self.subTest(interior=interior, protected=protected,driver=driver):
                            dso,_=self.link(personality,[provider],['-shared','-z','noexecstack'])
                            out,_=self.link(driver,[user,dso],['--dynamic-linker=/lib64/ld-linux-x86-64.so.2'])
                            result=self.run_tool([out],ok=False)
                            # Interior names denote separate DSO storage in both
                            # references. GNU also leaves strong exact aliases
                            # unexported; Bald follows LLD's exact-alias policy.
                            expected = int(not protected and (interior != 0 or driver == 'gnu'))
                            self.assertEqual(result.returncode,expected)
                            image=Elf(out)
                            syms=image.symbols(True)
                            self.assertEqual(syms['storage'][1],16)
                            self.assertEqual(image.bytes_at(image.symbols()['_start'][0],1),b'\xe8')
                            rel=self.run_tool(['readelf','-rW',out]).stdout
                            self.assertEqual(rel.count('R_X86_64_COPY'),1)
                            if not protected and interior==0 and driver!='gnu':
                                self.assertEqual(syms['alias'][0],syms['storage'][0])

    def test_f193_safe_icf_export_visibility(self):
        obj=self.source('fold.s', '.section .text.a,"ax",@progbits\n.globl a\n.type a,@function\na:mov $7,%eax;ret\n'
            '.section .text.b,"ax",@progbits\n.globl b\n.type b,@function\nb:mov $7,%eax;ret\n'
            '.section .text.c,"ax",@progbits\n.globl c\n.type c,@function\nc:mov $7,%eax;ret\n'
            '.section .text.d,"ax",@progbits\n.globl d\n.type d,@function\nd:mov $7,%eax;ret\n'
            '.section .text.start,"ax",@progbits\n.globl _start\n_start:call addresses@PLT;test %rax,%rax;sete %dil;movzbl %dil,%edi;mov $60,%eax;syscall\n.data\n.globl pairs\npairs:.quad a,b,c,d\n.addrsig\n')
        dep=self.source('dep.s','.text\n.globl addresses\naddresses:mov a@GOTPCREL(%rip),%rax;mov b@GOTPCREL(%rip),%rdx;sub %rdx,%rax;ret\n')
        dso,_=self.link('lld',[dep],['-shared'])
        for flags in [[],['--export-dynamic'],['--export-dynamic-symbol=a']]:
            observations=[]
            for driver in ['lld','bald-lld']:
                out,_=(self.retained if driver.startswith('bald') else self.link)(driver,[obj,dso],['--icf=safe','-e','_start','--dynamic-linker=/lib64/ld-linux-x86-64.so.2',*flags],output=self.root/(driver+'-icf'))
                self.run_tool([out])
                syms=Elf(out).symbols()
                values=struct.unpack('<4Q',Elf(out).bytes_at(syms['pairs'][0],32))
                observations.append([values[0]==values[1],values[2]==values[3]])
            self.assertEqual(observations[0],observations[1])
            self.assertFalse(observations[1][0])

    def test_f189_dwarf_headers_and_source_ownership(self):
        def stabs(path):
            data=path.read_bytes(); at=32; result=[]
            for _ in range(struct.unpack_from('<I',data,16)[0]):
                cmd,size=struct.unpack_from('<II',data,at)
                if cmd==2:
                    off,count,strings=struct.unpack_from('<III',data,at+8)
                    for i in range(count):
                        n,kind,_,_,_=struct.unpack_from('<IBBHQ',data,off+i*16)
                        if kind==0x64:
                            start=strings+n
                            result.append(data[start:data.index(0,start)].decode())
                at+=size
            return result
        for wide in [False,True]:
            pack=lambda v: struct.pack('<Q' if wide else '<I',v)
            for version in [2,3,4,5]:
                for kind in ([1,2,3,4,5,6] if version==5 else [1]):
                    for form in [8,14]:
                        header=struct.pack('<H',version)
                        if version==5:
                            header+=bytes([kind,8])+pack(0)
                            if kind in [4,5]: header+=struct.pack('<Q',123)
                            if kind in [2,6]: header+=struct.pack('<Q',321)+pack(len(header)+8+(8 if wide else 4))
                        else:
                            header+=pack(0)+b'\x08'
                        tag={2:0x41,6:0x41,4:0x4a}.get(kind,0x11)
                        abbrev=bytes([1,tag,0,3,form,0x1b,8,0,0,0])
                        body=header+b'\x01'+(b'owned.c\0' if form==8 else pack(0))+b'/build/source\0'
                        info=(b'\xff'*4+struct.pack('<Q',len(body)) if wide else pack(len(body)))+body
                        sections={'__debug_info':info,'__debug_abbrev':abbrev,'__debug_str':b'owned.c\0'}
                        asm='.text\n.globl _main\n_main:ret\n'+''.join(
                            '.section __DWARF,'+name+',regular,debug\n.byte '+','.join(map(str,value))+'\n'
                            for name,value in sections.items())
                        obj=self.source('dwarf.s',asm,['-target','x86_64-apple-macos11'])
                        if kind not in [2,6]:
                            decoded=self.run_tool(['llvm-dwarfdump','--debug-info',obj]).stdout
                            self.assertIn('owned.c',decoded)
                        for driver in [[BALD,'--no-fork','-static','-e','_main'],[str(reference_lld('ld64.lld'))]]:
                            with self.subTest(wide=wide,version=version,kind=kind,form=form,driver=driver[0]):
                                out=self.root/'macho'
                                self.run_tool([*driver,'-arch','x86_64','-platform_version','macos','13','13',obj,'-o',out])
                                names=stabs(out)
                                if kind not in [2,6]:
                                    self.assertIn('/build/source/owned.c', names + [str(Path(*names[:2]))])
                                else:
                                    self.assertNotIn('/build/source/owned.c', names)

    def test_f187_runtime_priority_and_real_shuffle(self):
        source='''#include <stdlib.h>
static int value;
__attribute__((constructor(101))) static void i1(void){value=value*10+1;}
__attribute__((constructor(202))) static void i2(void){value=value*10+2;}
__attribute__((constructor)) static void i3(void){value=value*10+3;}
__attribute__((destructor)) static void d3(void){value=value*10+3;}
__attribute__((destructor(202))) static void d2(void){value=value*10+2;}
__attribute__((destructor(101))) static void d1(void){value=value*10+1;_Exit(value==123321?0:99);}
int f0(void){return 10;} int f1(void){return 11;} int f2(void){return 12;}
int f3(void){return 13;} int f4(void){return 14;} int f5(void){return 15;}
int main(void){if(value!=123) _Exit(98);return 0;}
'''
        obj=self.source('priority.c',source,['-ffunction-sections','-fdata-sections'])
        orders=set()
        for flag in ['--reverse-sections', *[f'--shuffle-sections={seed}' for seed in range(16)]]:
            out=self.root/'priority'
            self.run_tool(['clang',f'--ld-path={BALD}',obj,'-Wl,--no-fork,'+flag,'-o',out])
            self.run_tool([out])
            symbols=Elf(out).symbols()
            orders.add(tuple(sorted(range(6), key=lambda i:symbols[f'f{i}'][0])))
        self.assertGreater(len(orders),8,'ordinary function sections must actually move')

    def test_f195_exidx_live_intervals(self):
        def entries(image):
            h=image.sections['.ARM.exidx']; data=image.section_bytes(h)
            result=[]
            for i in range(0,len(data),8):
                word,unwind=struct.unpack_from(image.endian+'II',data,i)
                delta=(word & 0x3fffffff)-(word & 0x40000000)
                result.append(((h[3]+i+delta)&0xffffffff,unwind))
            return result
        for thumb in [False,True]:
            mode='.thumb\n' if thumb else '.arm\n'
            functions=''
            for name in ['_start','same','other','dead']:
                functions+=f'.section .text.{name},"ax",%progbits\n'+mode+f'.globl {name}\n.type {name},%function\n'
                functions+=('.thumb_func\n' if thumb else '')+name+':\n.fnstart\n.save {r4,lr}\npush {r4,lr}\n'
                functions+=('mov r0,#2\n' if name=='other' else 'mov r0,#1\n')+'pop {r4,pc}\n.fnend\n'
            obj=self.source('unwind.s',functions+'.data\n.globl pointers\npointers:.word _start,same,other\n',['-target','armv7-linux-gnueabihf'])
            personality=self.source('personality.s','.text\n.globl __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0:bx lr\n',['-target','armv7-linux-gnueabihf'])
            for merge in ['--merge-exidx-entries','--no-merge-exidx-entries']:
                for icf in [[],['--icf=all']]:
                    for driver in ['lld','bald-lld']:
                        with self.subTest(thumb=thumb,merge=merge,icf=icf,driver=driver):
                            out,_=self.link(driver,[obj,personality],[merge,*icf,'--gc-sections','-u','same','-u','other','-u','pointers'])
                            image=Elf(out); table=entries(image); syms=image.symbols()
                            self.assertNotIn('dead',syms)
                            self.assertEqual([x[0] for x in table],sorted(set(x[0] for x in table)))
                            self.assertEqual(table[-1][1],1)
                            pointers=struct.unpack(image.endian+'III',image.bytes_at(syms['pointers'][0],12))
                            if icf:
                                self.assertEqual(pointers[0],pointers[1])
                            for pointer in pointers:
                                start=pointer&~1
                                row=[row for row in table if row[0]<=start][-1]
                                self.assertNotEqual(row[1],1)
                            for row in table:
                                if row[1]&0x80000000==0 and row[1]!=1:
                                    self.fail('fixture unexpectedly uses extab references')

    def test_f196_weak_tls_provider_transitions(self):
        getter=self.source('getter.c','extern __thread int hook __attribute__((weak)); void *get(void){return &hook;}', ['-fPIC','-O2'])
        provider=self.source('tls.c','__thread int hook=42;', ['-fPIC'])
        external,_=self.link('lld',[provider],['-shared'])
        import json
        probe='''import ctypes,json,sys
provider=ctypes.CDLL(sys.argv[2],mode=ctypes.RTLD_GLOBAL) if len(sys.argv)>2 else None
image=ctypes.CDLL(sys.argv[1]); image.get.restype=ctypes.c_void_p
value=image.get()
print(json.dumps([value is None, (value==ctypes.addressof(ctypes.c_int.in_dll(provider,'hook'))) if provider else None]))
'''
        for selected in [False, True, False, True]:
            for symbolic in [[],['-Bsymbolic']]:
                observed={}
                for driver in ['gnu','bald-gnu','lld','bald-lld']:
                    out,_=self.link(driver,[getter,*([provider] if selected else [])],['-shared',*symbolic],
                                    output=self.root/(driver+'.so'),cache=driver.startswith('bald'))
                    records=self.run_tool(['readelf','-rW',out]).stdout
                    symbolic_hook=[line.split()[2] for line in records.splitlines() if ' hook ' in line]
                    results=[]
                    for preload in [[],[external]]:
                        results.append(json.loads(self.run_tool([sys.executable,'-c',probe,out,*preload]).stdout))
                    observed[driver]=(symbolic_hook,results)
                self.assertEqual(observed['gnu'][1],observed['bald-gnu'][1])
                self.assertEqual(observed['lld'][1],observed['bald-lld'][1])

    def test_f196_cross_target_weak_loader_records(self):
        getter='extern __thread int hook __attribute__((weak)); void *get(void){return &hook;}'
        for triple in ['i386-linux-gnu','s390x-linux-gnu','aarch64-linux-gnu','armv7-linux-gnueabihf','riscv64-linux-gnu']:
            for model in ['global-dynamic','initial-exec']:
                extra=['-mtp=cp15'] if triple.startswith('armv7') else []
                obj=self.source('weak.c',getter,['-target',triple,'-O1','-fPIC','-ftls-model='+model,*extra])
                for mode in [['-shared'],['-pie','--dynamic-linker=/runtime/loader'],['--dynamic-linker=/runtime/loader']]:
                    seen=[]
                    for driver in ['lld','bald-lld']:
                        with self.subTest(triple=triple,model=model,mode=mode,driver=driver):
                            out,_=self.link(driver,[obj],[*mode,'-e','get','--unresolved-symbols=ignore-all'])
                            records=self.run_tool(['readelf','-rW',out]).stdout
                            hook=[line.split()[2] for line in records.splitlines() if ' hook ' in line]
                            seen.append(sorted(hook))
                    self.assertEqual(seen[0],seen[1],(triple,model,mode))

    def test_f185_f186_partial_unique_and_retained_threshold_changes(self):
        out=self.root/'retained-binning'
        for count in [248,251,8193,249]:
            obj=self.source('names.s','.text\n.globl _start\n_start:ret\n'
                '.section .debug_line,"",@progbits\n.rept 256\n.asciz "canonical debug source"\n.endr\n'+
                ''.join(f'.section .padding{i},"a",@progbits\n.byte 0\n' for i in range(count)))
            compressed=self.root/'legacy.o'
            self.run_tool(['objcopy','--compress-debug-sections=zlib-gnu',obj,compressed])
            for partial in [[],['-r']]:
                for flags in [[],['--unique=.debug_line']]:
                    expected=None
                    for inputs in [[obj,obj],[obj,compressed]]:
                        # Local copies avoid duplicate _start definitions while
                        # retaining both compressed and ordinary contributors.
                        auxiliary=self.root/'auxiliary.o'
                        self.run_tool(['objcopy','--localize-symbol=_start',inputs[1],auxiliary])
                        for threads in [1,4]:
                            image_path,_=self.retained('bald-gnu',[inputs[0],auxiliary],
                                [*partial,*flags,f'--threads={threads}'],output=out)
                            image=Elf(image_path); h=image.sections['.debug_line']
                            parts=[image.section_bytes(row) for row in image.headers if row[0]==h[0]]
                            if expected is None: expected=parts
                            self.assertEqual(parts,expected)

    def test_f192_retained_copy_provider_storage_changes(self):
        provider_path=self.root/'provider.so'; output=self.root/'consumer'
        for value,count in [(11,1),(22,4),(22,4),(11,1)]:
            provider=self.source('storage.s',f'.data\n.globl storage\n.type storage,@object\n.size storage,{count*4}\nstorage:.long {value}\n'+'.long 0\n'*(count-1)+
                '.text\n.globl address\naddress:mov storage@GOTPCREL(%rip),%rax;ret\n')
            self.link('lld',[provider],['-shared','-z','noexecstack'],output=provider_path)
            user=self.source('consumer.s','.text\n.globl _start\n_start:call address@PLT;lea storage(%rip),%rcx;cmp %rcx,%rax;jne fail\n'+
                f'cmpl ${value},(%rax);jne fail\nmovl $55,(%rax);cmpl $55,storage(%rip);jne fail\n'
                'xor %edi,%edi;jmp done\nfail:mov $1,%edi\ndone:mov $60,%eax;syscall\n')
            for driver in ['bald-gnu','bald-lld']:
                out,_=self.retained(driver,[user,provider_path],['--dynamic-linker=/lib64/ld-linux-x86-64.so.2'],output=output)
                self.assertEqual(Elf(out).symbols(True)['storage'][1],count*4)
                self.run_tool([out])

    def test_f187_fixed_sentinels_and_link_order_after_perturbation(self):
        head=self.source('crtbegin.s','.text\n.globl _start\n_start:ret\n.section .ctors,"aw",@progbits\n.quad -1\n.section .dtors,"aw",@progbits\n.quad -1\n')
        middle=self.source('crtbegin-middle.s','.text\n.globl middle\nmiddle:ret\n.section .ctors,"aw",@progbits\n.quad middle\n.section .dtors,"aw",@progbits\n.quad middle\n')
        tail=self.source('crtend.s','.section .ctors,"aw",@progbits\n.quad 0\n.section .dtors,"aw",@progbits\n.quad 0\n')
        linked=[]
        for i in range(5):
            linked.append(self.source(f'ordered{i}.s',f'.section .text.f{i},"ax",@progbits\n.globl f{i}\nf{i}:ret\n.section .meta,"ao",@progbits,.text.f{i}\n.quad f{i}\n'))
        objects=[head,middle,tail,*linked]
        partial,_=self.link('bald-gnu',objects,['-r'],output=self.root/'crtbegin-combined.o')
        for inputs in [objects,[partial]]:
            for flag in ['--reverse-sections',*[f'--shuffle-sections={i}' for i in range(8)]]:
                out,_=self.link('bald-gnu',inputs,[flag])
                image=Elf(out)
                for section in ['.ctors','.dtors']:
                    values=struct.unpack('<QQQ',image.section_bytes(image.sections[section]))
                    self.assertEqual(values,(2**64-1,image.symbols()['middle'][0],0))
                pointers=struct.unpack('<5Q',image.section_bytes(image.sections['.meta']))
                self.assertEqual(list(pointers),sorted(pointers),'SHF_LINK_ORDER must follow owner addresses')

    def test_f189_real_compiler_units_partial_maps_and_strip(self):
        def source_records(path):
            # llvm-nm provides an independent consumer of emitted stabs.
            return self.run_tool(['llvm-nm','--debug-syms',path]).stdout
        for arch in ['x86_64','arm64']:
            for version in [2,3,4,5]:
                # Clang restricts -gdwarf64 to ELF; synthetic Mach-O
                # fixtures above cover DWARF64 with independent LLD parsing.
                for wide in [False]:
                    obj=self.source('owned.c','int main(void){return 7;}',['-target',arch+'-apple-macos11','-g',f'-gdwarf-{version}',*(['-gdwarf64'] if wide else [])])
                    dwarf=self.run_tool(['llvm-dwarfdump','--debug-info',obj]).stdout
                    self.assertIn('DW_AT_name',dwarf)
                    self.assertIn('owned.c',dwarf)
                    common=['-arch',arch,'-platform_version','macos','13','13']
                    for strip in [[],['-S']]:
                        output=self.root/'debug-map'
                        self.run_tool([BALD,'--no-fork',*common,'-static','-e','_main',*strip,obj,'-o',output])
                        text=source_records(output)
                        self.assertEqual('owned.c' in text,not strip)
                    partial=self.root/'partial.o'
                    self.run_tool([BALD,'--no-fork',*common,'-r',obj,'-o',partial])
                    output=self.root/'from-partial'
                    self.run_tool([BALD,'--no-fork',*common,'-static','-e','_main',partial,'-o',output])
                    self.assertIn('owned.c',source_records(output))

    def test_f193_versioned_protected_aliases_keep_address_identity(self):
        version=self.root/'versions.map'; version.write_text('V1 { global: a; b; alias_a; probe; local: *; };')
        for protected in [False,True]:
            obj=self.source('exports.s','.section .text.a,"ax",@progbits\n.globl a,b,alias_a\n.type a,@function\na:ret\n'
                '.section .text.b,"ax",@progbits\n.type b,@function\nb:ret\n.set alias_a,a\n'+('.protected a,b\n' if protected else '')+
                '.text\n.globl probe\nprobe:mov a@GOTPCREL(%rip),%rax;mov b@GOTPCREL(%rip),%rdx;cmp %rdx,%rax;sete %al;movzbl %al,%eax;ret\n.addrsig\n')
            for flags in [[],['--version-script='+str(version)],[]]:
                observations=[]
                for driver in ['lld','bald-lld']:
                    out,_=(self.retained if driver.startswith('bald') else self.link)(driver,[obj],['-shared','-z','noexecstack','--icf=safe',*flags],output=self.root/(driver+'.so'))
                    symbols=Elf(out).symbols(True)
                    self.assertEqual(symbols['a'][0],symbols['alias_a'][0])
                    self.assertNotEqual(symbols['a'][0],symbols['b'][0])
                    observations.append([(symbols[name][2],symbols[name][3],symbols[name][5]) for name in ['a','b','alias_a']])
                    probe='import ctypes,sys; x=ctypes.CDLL(sys.argv[1]); sys.exit(x.probe())'
                    self.run_tool([sys.executable,'-c',probe,out])
                self.assertEqual(observations[0],observations[1])

    def test_f195_partial_links_and_noncode_gaps(self):
        obj=self.source('intervals.s','.syntax unified\n.arm\n'+''.join(
            f'.section .text.{name},"ax",%progbits\n.globl {name}\n.type {name},%function\n{name}:\n.fnstart\n.save {{r4,lr}}\npush {{r4,lr}}\nmov r0,#{i+1}\npop {{r4,pc}}\n.fnend\n'
            for i,name in enumerate(['_start','far']))+
            '.globl alias_start\n.set alias_start,_start\n.text\n.globl __aeabi_unwind_cpp_pr0\n__aeabi_unwind_cpp_pr0:bx lr\n',['-target','armv7-linux-gnueabihf'])
        script=self.root/'intervals.ld';script.write_text('SECTIONS { .text 0x10000 : { *(.text) *(.text._start) } .gap 0x11000 : { BYTE(7); } .far 0x20000 : { *(.text.far) } .ARM.exidx 0x30000 : { *(.ARM.exidx*) } }')
        partial,_=self.link('bald-lld',[obj],['-r'])
        for inputs in [[obj],[partial]]:
            for driver in ['lld','bald-lld']:
                out,_=self.link(driver,inputs,['-T',script,'-u','far'])
                image=Elf(out);h=image.sections['.ARM.exidx'];data=image.section_bytes(h);rows=[]
                for at in range(0,len(data),8):
                    word,value=struct.unpack_from('<II',data,at)
                    delta=(word&0x3fffffff)-(word&0x40000000)
                    rows.append(((h[3]+at+delta)&0xffffffff,value))
                self.assertEqual([r[0] for r in rows],sorted(set(r[0] for r in rows)))
                self.assertEqual(image.sections['.gap'][2]&4,0) # noncode need not have a distinct unwind entry
                self.assertEqual(rows[-1][1],1)
                self.assertEqual(rows[-1][0],0x2000c)
                syms=image.symbols();self.assertEqual(syms['_start'][0],syms['alias_start'][0])
                for name in ['_start','far']:
                    start=syms[name][0]
                    self.assertNotEqual([r for r in rows if r[0]<=start][-1][1],1)

    def test_f189_declared_unit_bounds_prevent_fake_source(self):
        for wide in [False,True]:
            pack=lambda v: struct.pack('<Q' if wide else '<I',v)
            body=struct.pack('<H',4)+pack(0)+b'\x08\x01cross-unit.c\0'
            # The bytes after version belong outside the declared unit.
            info=(b'\xff'*4 if wide else b'')+pack(2)+body
            abbrev=bytes([1,0x11,0,3,8,0,0,0])
            asm='.text\n.globl _main\n_main:ret\n'+''.join(
                '.section __DWARF,'+name+',regular,debug\n.byte '+','.join(map(str,data))+'\n'
                for name,data in [('__debug_info',info),('__debug_abbrev',abbrev)])
            obj=self.source('bounded.s',asm,['-target','x86_64-apple-macos11'])
            output=self.root/'bounded'
            self.run_tool([BALD,'--no-fork','-arch','x86_64','-static','-e','_main','-platform_version','macos','13','13',obj,'-o',output])
            self.assertNotIn('cross-unit.c',self.run_tool(['llvm-nm','--debug-syms',output]).stdout)

    def test_f186_script_selected_partitions_across_dispatch_and_edits(self):
        objects=[self.source(f'script{i}.s',f'.section .payload,"a",@progbits\n.globl item{i}\nitem{i}:.byte {i+1}\n.section .empty,"a",@progbits\n') for i in range(3)]
        base=self.source('scriptbase.s','.text\n.globl _start\n_start:ret\n')
        overhead=Elf(base).shnum+sum(Elf(p).shnum for p in objects)
        script=self.root/'group.ld';output=self.root/'script-retained'
        for destination in ['.mapped','.changed']:
            script.write_text('SECTIONS { .text 0x400000 : { *(.text) } '+destination+' : { *(.payload) } }')
            for total in [8191,8192,8193]:
                filler=self.source('scriptbase.s','.text\n.globl _start\n_start:ret\n'+''.join(f'.section .padding{i},"a",@progbits\n.byte 0\n' for i in range(total-overhead)))
                for flags in [[],['--unique'],['--unique=.payload'],['--unique=.pay*']]:
                    partitions=[]
                    for driver in ['gnu','bald-gnu']:
                        out,_=(self.retained if driver.startswith('bald') else self.link)(driver,[filler,*objects],['-T',script,*flags],output=output)
                        image=Elf(out);syms=image.symbols();parts=[syms[f'item{i}'][4] for i in range(3)]
                        partitions.append([[a==b for b in parts] for a in parts])
                        for i in range(3):self.assertEqual(image.bytes_at(syms[f'item{i}'][0],1),bytes([i+1]))
                    self.assertEqual(partitions[0],partitions[1],(destination,total,flags))

if __name__ == '__main__':
    unittest.main()
