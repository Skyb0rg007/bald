#!/usr/bin/env python3
"""Real-object regressions for the remaining frozen oldest dozen."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols
Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCES = (True,) if os.environ.get('BALD_REFERENCES_ONLY') else (True, False)

class Remaining(Audit):
    def image(self, flavor, objects, flags=(), reference=False, warm=False):
        if not reference and os.environ.get('BALD_RETAINED_MATRIX'):
            image, _ = self.compare(flavor, objects, flags)
            self.compare(flavor, objects, flags)
            return image
        result, image = self.link(flavor, objects, flags, reference=reference, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def test_f1612_descriptor_alignment_in_image(self):
        for arch in ('x86_64','arm64'):
            obj=self.obj('tlv','.text\n.globl _main\n_main: ret\n.data\n.byte 1\n.section __DATA,__thread_vars,thread_local_variables\n.globl _tl\n_tl: .quad __tlv_bootstrap,0,_tlinit\n.section __DATA,__thread_data,thread_local_regular\n_tlinit: .byte 1\n',target=arch+'-apple-macos13')
            for reference in REFERENCES:
                for flags in ([],['-no_fixup_chains']):
                    image=self.image('ld64.lld',[obj],['-arch',arch,'-platform_version','macos','13.0','13.0','-dylib','-install_name','/usr/lib/libtlv.dylib','-undefined','dynamic_lookup',*flags],reference)
                    data=image.read_bytes();offset=32;found=False
                    for _ in range(struct.unpack_from('<I',data,16)[0]):
                        command,size=struct.unpack_from('<II',data,offset)
                        if command==0x19:
                            count=struct.unpack_from('<I',data,offset+64)[0]
                            for index in range(count):
                                section=offset+72+index*80
                                if data[section:section+16].split(bytes([0]))[0]!=b'__thread_vars':continue
                                address=struct.unpack_from('<Q',data,section+32)[0]
                                file,alignment=struct.unpack_from('<II',data,section+48)
                                self.assertGreaterEqual(alignment,3);self.assertEqual(address%8,0);self.assertEqual(file%8,0);found=True
                        offset+=size
                    self.assertTrue(found)

    def test_f1613_dead_personality(self):
        for arch in ('x86_64', 'arm64'):
            for live in (False, True):
                source = '.text\n.globl _main\n_main:\n'+('callq _dead\n' if live and arch=='x86_64' else 'bl _dead\n' if live else '')+'ret\n_dead: .cfi_startproc\n.cfi_personality 155, _pers_only_dead\n.cfi_lsda 16, Lexc\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n.globl _pers_only_dead\n_pers_only_dead: ret\n.section __TEXT,__gcc_except_tab\nLexc: .quad 0\n.subsections_via_symbols\n'
                obj=self.obj('unwind',source,target=arch+'-apple-macos13')
                for reference in REFERENCES:
                    image=self.image('ld64.lld',[obj],['-static','-arch',arch,'-e','_main','-platform_version','macos','13.0','13.0','-dead_strip'],reference)
                    nm=self.checked(['llvm-nm',image]).decode()
                    self.assertEqual('_pers_only_dead' in nm,live,(arch,reference,nm))

    def test_f1613_multiple_personalities_and_unsplit_atoms(self):
        for arch in ('x86_64','arm64'):
            for split in (False,True):
                call='callq' if arch=='x86_64' else 'bl'
                source='.text\n.globl _main\n_main: '+call+' _f2\n'+call+' _f4\nret\n'
                for index in range(6):
                    source+=f'_f{index}: .cfi_startproc\n.cfi_personality 155, _pers{index}\n.cfi_escape 0x2e,0\nret\n.cfi_endproc\n.globl _pers{index}\n_pers{index}: ret\n'
                if split:source+='.subsections_via_symbols\n'
                obj=self.obj('many-unwind',source,target=arch+'-apple-macos13')
                expected=None
                for reference in REFERENCES:
                    image=self.image('ld64.lld',[obj],['-static','-arch',arch,'-e','_main','-platform_version','macos','13.0','13.0','-dead_strip'],reference)
                    nm=self.checked(['llvm-nm',image]).decode()
                    kept={index for index in range(6) if f' _pers{index}\n' in nm}
                    if reference:expected=kept
                    else:self.assertEqual(kept,expected)
                    if split:self.assertEqual(kept,{2,4})

    def test_f1614_missing_alias_warning(self):
        for arch in ('x86_64','arm64'):
            obj=self.obj('alias','.text\n.globl _main\n.p2align 2\n_main: ret\n',target=arch+'-apple-macos13')
            common=['-arch',arch,'-platform_version','macos','13.0','13.0','-dylib','-alias','_missing','_alias']
            for reference in REFERENCES:
                result,image=self.link('ld64.lld',[obj],common,reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.assertIn(b'undefined base symbol',result.stderr)
                self.assertNotIn('_alias',self.checked(['llvm-nm',image]).decode())
                result,_=self.link('ld64.lld',[obj],[*common,'-fatal_warnings'],reference=reference,output='fatal')
                self.assertNotEqual(result.returncode,0)

    def test_f1615_fp16_real_object(self):
        assembly = self.root/'fp16.s'
        assembly.write_text('.functype run () -> (v128)\n.globl run\nrun:\n.functype run () -> (v128)\nf32.const 1.5\nf16x8.splat\nend_function\n.functype getref () -> (funcref)\n.globl getref\ngetref:\n.functype getref () -> (funcref)\nref.func run\nend_function\n')
        obj=assembly.with_suffix('.o')
        self.checked(['llvm-mc','--triple=wasm32','-mattr=+simd128,+reference-types,+fp16','-filetype=obj',assembly,'-o',obj])
        for reference in REFERENCES:
            image=self.image('wasm-ld',[obj],['--no-entry','--export=run','--export=getref'],reference)
            self.assertIn(bytes.fromhex('fd a0 02'),image.read_bytes())
        if not os.environ.get('BALD_REFERENCES_ONLY'):
            self.compare('wasm-ld',[obj],['--no-entry','--export=run','--export=getref'])

    def test_f1616_tls_map_addresses(self):
        path=self.root/'tls.c';path.write_text('_Thread_local int t1=5; _Thread_local int tz; int g=7; int _start(void){return t1+tz+g;}')
        obj=self.root/'tls.o';self.checked(['clang','--target=wasm32','-O2','-matomics','-mbulk-memory','-c',path,'-o',obj])
        for reference in REFERENCES:
            mapfile=self.root/'tls.map'
            self.image('wasm-ld',[obj],['--shared-memory','--max-memory=131072','-Map='+str(mapfile)],reference)
            lines=mapfile.read_text().splitlines()
            segment=next(l for l in lines if l.split()[-1:]==['.tdata'])
            self.assertGreater(int(segment.split()[0],16),0x1000,segment)
            symbol=next(l for l in lines if l.split()[-1:]==['t1'])
            self.assertEqual(int(symbol.split()[0],16),0,symbol)

    def test_f1617_exports_section(self):
        obj=self.obj('exports','.text\n.globl foo,baz\n.type foo,@function\nfoo: ret\nbaz: ret\n.section .exports,"",@progbits\n.asciz "foo"\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj],['-shared','--version-exports-section=VX'],reference)
            self.assertNotIn('.exports',elf(image)['sections'])
            dyn=self.checked(['readelf','--dyn-syms','-W',image]).decode()
            self.assertIn('foo@@VX',dyn);self.assertNotIn(' baz',dyn)

    def test_f1617_exports_section_edits(self):
        obj=self.obj('exports-edit','.section .text.foo,"ax",@progbits\n.globl foo\nfoo: ret\n.section .text.baz,"ax",@progbits\n.globl baz\nbaz: ret\n.section .exports,"",@progbits\n.asciz "foo"\n')
        flags=['-shared','--version-exports-section=VX']
        if os.environ.get('BALD_REFERENCES_ONLY'):
            image=self.image('bald',[obj],flags,True)
            self.assertIn('foo@@VX',self.checked(['readelf','--dyn-syms','-W',image]).decode());return
        self.compare('bald',[obj],flags)
        section=elf(obj)['sections']['.exports'][0]
        data=bytearray(obj.read_bytes());data[section[4]:section[4]+4]=b'baz'+bytes([0]);obj.write_bytes(data)
        image,_=self.compare('bald',[obj],flags)
        symbols=self.checked(['readelf','--dyn-syms','-W',image]).decode()
        self.assertIn('baz@@VX',symbols);self.assertNotIn('foo@@VX',symbols)
        image,_=self.compare('bald',[obj],['-shared','--version-exports-section=VY'])
        self.assertIn('baz@@VY',self.checked(['readelf','--dyn-syms','-W',image]).decode())

    def test_f1617_exports_section_collection(self):
        obj=self.obj('exports-gc','.section .text.foo,"ax",@progbits\n.globl foo\nfoo: ret\n.section .text.baz,"ax",@progbits\n.globl baz\nbaz: ret\n.section .exports,"",@progbits\n.asciz "foo"\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj],['-shared','--gc-sections','--version-exports-section=VX'],reference)
            symbols=elf_symbols(elf(image));self.assertNotIn('baz',symbols)
            self.assertIn('foo',symbols)

    def test_f1618_ifunc_retained_relocations(self):
        obj=self.obj('ifunc','.text\n.globl _start\n_start: movq ifn@GOTPCREL(%rip),%rax\ncall *%rax\ncall *ifn@GOTPCREL(%rip)\nmov $60,%eax\nxor %edi,%edi\nsyscall\n.type ifn,@gnu_indirect_function\nifn: lea impl(%rip),%rax\nret\nimpl: ret\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj],['--emit-relocs'],reference)
            rel=self.checked(['readelf','-rW',image]).decode()
            if reference:
                self.assertIn('R_X86_64_REX_GOTPCRELX',rel)
            else:
                self.assertNotRegex(rel, r'R_X86_64_PC32\s+[^\n]*\sifn\s')
                self.assertIn('.iplt - 4', rel)
                parsed=elf(image);sections=parsed['sections']
                symrow,symbols=sections['.symtab'];textrow,text=sections['.text']
                relocations=sections['.rela.text'][1];checked=0
                for at in range(0,len(relocations),24):
                    address,info,addend=struct.unpack_from('<QQq',relocations,at)
                    if info & 0xffffffff != 2: continue
                    symbol=struct.unpack_from('<IBBHQQ',symbols,(info>>32)*symrow[9])
                    actual=struct.unpack_from('<I',text,address-textrow[3])[0]
                    self.assertEqual(actual,(symbol[4]+addend-address)&0xffffffff)
                    checked+=1
                self.assertEqual(checked,2)


    def test_f1619_import_versions(self):
        lib=self.obj('lib','.text\n.globl foo\n.type foo,@function\nfoo: ret\n.data\n.globl dv\n.type dv,@object\n.size dv,4\ndv: .long 5\n')
        version=self.root/'v.map';version.write_text('VA { global: foo; dv; local: *; };')
        dso=self.image('bald',[lib],['-shared','--version-script='+str(version)],True)
        shared=self.root/'libA.so';shared.write_bytes(dso.read_bytes())
        obj=self.obj('use','.text\n.globl _start\n_start: call foo@PLT\nmov dv(%rip),%eax\nret\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj,shared],reference=reference)
            symbols=elf_symbols(elf(image))
            self.assertIn('foo@VA',symbols);self.assertIn('dv@VA',symbols)
        explicit=self.obj('explicit-use','.text\n.globl _start\n_start: call versioned@PLT\nret\n.symver versioned,foo@VA\n')
        for reference in REFERENCES:
            image=self.image('bald',[explicit,shared],reference=reference)
            symbols=elf_symbols(elf(image))
            self.assertIn('foo@VA',symbols);self.assertNotIn('foo@VA@VA',symbols)

    def test_f1619_version_spelling_boundaries(self):
        names=['a','bc','def','ghij','klmno','pqrstu','vwxyzab','cdefghij','longer_than_eight']
        names.append('n'*2048)
        versions=['V'+str(index)+'x'*index for index in range(len(names))]
        versions[-1]='V'+'x'*2050
        lib=self.obj('spelling-lib','.text\n'+''.join(f'.globl {name}\n.type {name},@function\n{name}: ret\n' for name in names))
        mapping=self.root/'spelling.map';mapping.write_text(''.join(version+' { global: '+name+'; '+('local: *; ' if index==len(names)-1 else '')+'};\n' for index,(name,version) in enumerate(zip(names,versions))))
        shared=self.image('bald',[lib],['-shared','--version-script='+str(mapping)],True)
        provider=self.root/'spelling.so';provider.write_bytes(shared.read_bytes())
        obj=self.obj('spelling-use','.text\n.globl _start\n_start:\n'+''.join(f'call {name}@PLT\n' for name in names)+'ret\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj,provider],reference=reference)
            symbols=elf_symbols(elf(image))
            for name,version in zip(names,versions):self.assertIn(name+'@'+version,symbols)

    def test_f1620_unused_root_dynsym(self):
        obj=self.obj('root','.text\n.globl f\nf: ret\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj],['-shared','-u','undx'],reference)
            self.assertNotIn(' undx',self.checked(['readelf','--dyn-syms','-W',image]).decode())
            self.assertIn('undx',elf_symbols(elf(image)))

    def test_f1621_output_osabi(self):
        for extra in ('.section .text.r,"axR"\nr: ret\n','.data\n.globl u\n.hidden u\n.type u,@gnu_unique_object\nu: .long 1\n'):
            obj=self.obj('abi','.text\n.globl _start\n_start: ret\n'+extra)
            for reference in REFERENCES:
                image=self.image('bald',[obj],['-shared'],reference)
                self.assertEqual(image.read_bytes()[7],0)

    def test_f1621_partial_and_stripped_osabi(self):
        for extra in ('.section .text.r,"axR"\nr: ret\n','.data\n.globl u\n.type u,@gnu_unique_object\nu: .long 1\n'):
            obj=self.obj('abi_more','.text\n.globl _start\n_start: ret\n'+extra)
            for flags in ([],['-r'],['-s'],['-shared','-s']):
                expected=None
                for reference in REFERENCES:
                    image=self.image('bald',[obj],flags,reference)
                    if reference: expected=image.read_bytes()[7]
                    else: self.assertEqual(image.read_bytes()[7],expected,(extra,flags))

    def test_f1622_canonical_ifunc_symtab(self):
        obj=self.obj('canonical','.text\n.globl _start\n_start: lea ifn(%rip),%rax\nret\n.globl ifn\n.type ifn,@gnu_indirect_function\nifn: ret\n')
        dep=self.obj('dependency','.text\n.globl f\nf: ret\n')
        dso=self.image('bald',[dep],['-shared'],True); shared=self.root/'dep.so';shared.write_bytes(dso.read_bytes())
        for reference in REFERENCES:
            image=self.image('bald',[obj,shared],['-E'],reference)
            text=self.checked(['readelf','-sW',image]).decode()
            rows=[l.split() for l in text.splitlines() if l.split()[-1:]==['ifn']]
            self.assertEqual(len(rows),2,text)
            self.assertEqual(rows[0][1:],rows[1][1:]);self.assertEqual(rows[0][3],'FUNC')
            self.assertEqual(image.read_bytes()[7],0)

    def test_f1623_untyped_call_and_address(self):
        lib=self.obj('nf','.text\n.globl nf\nnf: mov $42,%eax\nret\n')
        dso=self.image('bald',[lib],['-shared'],True);shared=self.root/'libnf.so';shared.write_bytes(dso.read_bytes())
        obj=self.obj('use_nf','.text\n.globl _start\n_start: mov $nf,%r12\ncall nf@PLT\ncmp $42,%eax\njne fail\ncall *%r12\ncmp $42,%eax\njne fail\nxor %edi,%edi\njmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\nsyscall\n')
        for reference in REFERENCES:
            image=self.image('bald',[obj,shared],['--dynamic-linker=/lib64/ld-linux-x86-64.so.2'],reference)
            self.assertEqual(self.tool([image]).returncode,0)

if __name__=='__main__': unittest.main()
