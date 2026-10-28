#!/usr/bin/env python3
"""Round-2 DSO identity, PROVIDE demand and command-line reference witnesses."""
from pathlib import Path
import os
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Repairs(Audit):
    def shared(self, name, source, flags=()):
        path = self.root / (name + '.c')
        output = self.root / (name + '.so')
        path.write_text(source)
        self.checked(['gcc', '-shared', '-fPIC', path, *flags, '-o', output])
        return output

    def images(self, mode, objects, flags=(), success=True):
        ref, reference = self.link(mode, objects, flags, output='reference', reference=True)
        self.assertEqual(ref.returncode == 0, success, ref.stderr.decode(errors='replace'))
        candidate, _ = self.compare(mode, objects, flags, success=success)
        return [reference, candidate] if success else []

    def test_F734_only_first_soname_resolves_symbols(self):
        first = self.shared('first', 'int first(void){return 1;}', ['-Wl,-soname,libdup.so'])
        second = self.shared('second', 'int second(void){return 2;}', ['-Wl,-soname,libdup.so'])
        obj = self.obj('use', '.text\n.globl _start\n_start: call second\nret\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj, first, second], success=False)
            self.images(mode, [obj, second, first])
            script = self.root / 'inputs.ld'
            script.write_text('INPUT(' + str(first) + ' ' + str(second) + ')\n')
            self.images(mode, [obj, script], success=False)

    def test_F734_gnu_dropped_as_needed_identity_allows_later_provider(self):
        first=self.shared('first','int first(void){return 1;}', ['-Wl,-soname,libdup.so'])
        second=self.shared('second','int second(void){return 2;}', ['-Wl,-soname,libdup.so'])
        obj=self.obj('use','.text\n.globl _start\n_start: call second\nret\n')
        both=self.obj('both','.text\n.globl _start\n_start: call first\ncall second\nret\n')
        for mode in ['bald','ld.lld']:
            self.images(mode,[obj,first,second],['--as-needed'],mode=='bald')
            self.images(mode,[both,first,second],['--as-needed'],False)
            self.images(mode,[],['--as-needed',obj,first,'--no-as-needed',second],mode=='bald')

    def test_F734_later_non_as_needed_duplicate_forces_canonical_loader_demand(self):
        first=self.shared('first','int foo(void){return 1;} int afn(void){return 1;}', ['-Wl,-soname,libdup.so'])
        second=self.shared('second','int foo(void){return 2;} int bfn(void){return 2;}', ['-Wl,-soname,libdup.so'])
        empty=self.obj('empty','.text\n.globl _start\n_start: ret\n')
        weak=self.obj('weak','.text\n.globl _start\n.weak foo\n_start: mov foo@GOTPCREL(%rip),%rax\ncall bfn\nret\n')
        for mode in ['bald','ld.lld']:
            for obj,shared in [(empty,False),(empty,True),(weak,True)]:
                flags=[obj,'--as-needed',first,'--no-as-needed',second,*(['-shared'] if shared else [])]
                for output in self.images(mode,[],flags):
                    dynamic=self.checked(['readelf','-dW',output]).decode()
                    self.assertEqual(dynamic.count('Shared library: [libdup.so]'),1)
                    if mode=='ld.lld' and obj==weak:
                        syms=self.checked(['readelf','--dyn-syms','--wide',output]).decode()
                        row=next(line for line in syms.splitlines() if line.endswith(' bfn'))
                        self.assertIn('NOTYPE',row)  # The duplicate's definitions stay excluded.

    def test_F734_dependent_library_promotes_an_earlier_canonical_DSO(self):
        first=self.shared('first','int first_only(void){return 1;}', ['-Wl,-soname,libdup.so'])
        second=self.shared('second','int second_only(void){return 2;}', ['-Wl,-soname,libdup.so'])
        obj=self.obj('deplibs','.text\n.globl _start\n_start: ret\n.section .deplibs,"MS",@llvm_dependent_libraries,1\n.asciz "'+str(second)+'"\n')
        for output in self.images('ld.lld',[],['--as-needed',first,'--no-as-needed',obj]):
            self.assertIn('Shared library: [libdup.so]',self.checked(['readelf','-dW',output]).decode())
        # Requesting only the duplicate's symbol still fails: the earlier file
        # supplies symbols even when dependency expansion makes it required.
        reference=self.obj('second-ref','.text\n.globl _start\n_start: call second_only\nret\n.section .deplibs,"MS",@llvm_dependent_libraries,1\n.asciz "'+str(second)+'"\n')
        self.images('ld.lld',[],['--as-needed',first,'--no-as-needed',reference],False)

    def test_F734_lto_dependent_library_keeps_the_first_DSO_identity(self):
        first=self.shared('first','int first_only(void){return 1;}', ['-Wl,-soname,libdup.so'])
        second=self.shared('second','int second_only(void){return 2;}', ['-Wl,-soname,libdup.so'])
        source=self.root/'empty.c';source.write_text('void _start(void){}')
        for mode in ['-flto','-flto=thin']:
            obj=self.root/'empty.o'
            self.checked(['clang','-O2',mode,'-Xclang','--dependent-lib='+str(second),'-c',source,'-o',obj])
            for output in self.images('ld.lld',[],['--as-needed',first,'--no-as-needed',obj]):
                self.assertIn('Shared library: [libdup.so]',self.checked(['readelf','-dW',output]).decode())

    def test_F763_defsym_before_positional_provide_keeps_identity(self):
        obj = self.obj('use', '.text\n.globl _start,f\n_start: f: ret\n')
        script = self.root / 'provide.ld'
        for source in ['PROVIDE(a = f);', 'PROVIDE(a = f); PROVIDE(b = f);', 'PROVIDE(a = f); PROVIDE(a = f);']:
            script.write_text(source)
            for mode in ['bald', 'ld.lld']:
                for flags in [['--defsym=d=f'], ['--defsym=d=f', '--defsym=e=f']]:
                    self.images(mode, [obj, script], flags)

    def test_F737_zero_version_index_obeys_frontend(self):
        script = self.root / 'version.map'
        script.write_text('V1 { global: s0; local: *; };\n')
        lib = self.shared('lib', 'int s0(void){return 1;}', ['-Wl,--version-script=' + str(script)])
        decoded = elf(lib)
        data = bytearray(lib.read_bytes())
        symbols, dynstr = decoded['sections']['.dynsym'], decoded['sections']['.dynstr'][1]
        for index in range(symbols[0][5] // 24):
            at = symbols[0][4] + 24 * index
            name = struct.unpack_from('<I', data, at)[0]
            if dynstr[name:].split(b'\0', 1)[0] == b's0':
                struct.pack_into('<H', data, decoded['sections']['.gnu.version'][0][4] + 2 * index, 0)
        lib.write_bytes(data)
        obj = self.obj('use', '.text\n.globl _start\n_start: call s0\nret\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj, lib], success=mode == 'bald')

    def test_F739_first_dso_reference_keeps_weak_binding(self):
        weak = self.shared('weak', 'int missing(void) __attribute__((weak)); int weak_fn(void){return missing ? missing() : -1;}')
        strong = self.shared('strong', 'int missing(void); int strong_fn(void){return missing();}')
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj, weak, strong], success=mode == 'ld.lld')
            self.images(mode, [obj, strong, weak], success=False)

    def test_F910_collected_object_reference_does_not_satisfy_dso(self):
        lib = self.shared('lib', 'int missing(void); int get(void){return missing();}')
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ncall missing\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj, lib], ['--gc-sections'], success=False)

    def test_F757_defsym_cycles_never_panic(self):
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n')
        for mode in ['bald', 'ld.lld']:
            for aliases in [['--defsym=x=x'], ['--defsym=x=y'], ['--defsym=x=y', '--defsym=y=x']]:
                success = len(aliases) == 2 or (mode == 'ld.lld' and aliases == ['--defsym=x=x'])
                self.images(mode, [obj], ['-shared', *aliases], success=success)

    def test_F864_unreferenced_hidden_undefined(self):
        obj = self.obj('use', '.hidden unused\n.text\n.globl _start\n_start: ret\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj], success=mode == 'ld.lld')

    def test_F917_losing_weak_comdat_is_weak_undefined_in_lld(self):
        winner = self.obj('winner', '.section .text.group,"axG",@progbits,sig,comdat\n.globl sig\nsig: ret\n.text\n.globl _start\n_start: ret\n')
        loser = self.obj('loser', '.section .text.group,"axG",@progbits,sig,comdat\n.globl sig\nsig: ret\n.weak foo\nfoo: ret\n.data\n.quad foo\n')
        for mode in ['ld.lld']:
            for output in self.images(mode, [winner, loser], success=mode == 'ld.lld'):
                self.assertIn(' w foo', self.checked(['nm', output]).decode())

    def test_F736_just_symbols_dso_personality(self):
        lib = self.shared('lib', 'int jf(void){return 3;}')
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n.data\n.quad jf\n')
        for mode in ['bald', 'ld.lld']:
            self.images(mode, [obj], ['--just-symbols=' + str(lib)], success=mode == 'ld.lld')

    def test_F735_weak_dso_references_demand_provide_and_markers(self):
        lib = self.shared('lib', 'extern char myprov[] __attribute__((weak)); extern char __start_wsec[] __attribute__((weak)); void *get(int x){return x ? myprov : __start_wsec;}')
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n.section wsec,"aw"\n.long 1,2,3\n')
        script = self.root / 'provide.ld'
        script.write_text('PROVIDE(myprov = 0x1234);\n')
        for mode in ['bald', 'ld.lld']:
            for output in self.images(mode, [obj, script, lib]):
                syms = self.checked(['readelf', '--dyn-syms', '--wide', output]).decode()
                self.assertIn(' myprov', syms)
                self.assertIn(' __start_wsec', syms)
                self.assertIn('0000000000001234', syms)

    def test_F735_dso_definitions_also_demand_executable_markers(self):
        lib = self.shared('lib', 'extern int __start_wsec[]; static int x __attribute__((used,section("wsec")))=5; int get(void){return __start_wsec[0];}')
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n.section wsec,"aw"\n.long 6\n')
        for mode in ['bald', 'ld.lld']:
            for output in self.images(mode, [obj, lib]):
                section = elf(output)['sections']['wsec'][0]
                syms = self.checked(['readelf', '--dyn-syms', '--wide', output]).decode()
                row = next(s for s in syms.splitlines() if s.endswith(' __start_wsec'))
                self.assertEqual(int(row.split()[1], 16), section[3])

    def test_F933_cli_references_demand_provide(self):
        obj = self.obj('use', '.text\n.globl _start\n_start: ret\n')
        script = self.root / 'provide.ld'
        script.write_text('PROVIDE(provided = 0x1234);\n')
        for mode in ['bald', 'ld.lld']:
            for flags in [['-u', 'provided'], ['--require-defined=provided']] if mode == 'bald' else [['-u', 'provided']]:
                for output in self.images(mode, [obj, script], flags):
                    syms = self.checked(['nm', output]).decode()
                    self.assertIn('0000000000001234 A provided', syms)
            for output in self.images(mode, [obj, script], ['-e', 'provided']):
                self.assertEqual(struct.unpack_from('<Q', output.read_bytes(), 24)[0], 0x1234 if mode == 'bald' else 0)

    def test_F733_versioned_dso_reference_does_not_export_plain_executable_definition(self):
        script = self.root / 'version.map'
        script.write_text('V1 { global: foo; local: *; };\n')
        old = self.shared('old', 'int foo(void){return 1;}', ['-Wl,--version-script=' + str(script), '-Wl,-soname,libB.so'])
        lib = self.shared('libA', 'int foo(void); int a_fn(void){return foo();}', [old, '-Wl,-soname,libA.so'])
        newer = self.shared('new', 'int compat(void){return 1;} __asm__(".symver compat,foo@V1");', ['-Wl,--version-script=' + str(script), '-Wl,-soname,libB.so'])
        obj = self.obj('use', '.text\n.globl _start,foo\n_start: call a_fn\nret\nfoo: ret\n')
        for mode in ['bald', 'ld.lld']:
            for output in self.images(mode, [obj, lib, newer]):
                syms = self.checked(['readelf', '--dyn-syms', '--wide', output]).decode()
                self.assertFalse(any(row.split()[-1].split('@')[0] == 'foo' for row in syms.splitlines() if row.split()))

    def test_F738_requests_recheck_retained_providers(self):
        lib=self.shared('requested', 'int c_fn(void){return 3;}', ['-Wl,-soname,libC.so'])
        obj=self.obj('entry', '.text\n.globl _start\n_start: ret\n')
        for needed in [[], ['--as-needed']]:
            self.images('bald', [obj,lib], [*needed,'--require-defined=c_fn'], not needed)
        for request,kept in [('-u',False),('--undefined-glob',True)]:
            for objects in [[obj,lib],[lib,obj]]:
                for output in self.images('ld.lld', objects, ['--as-needed',request,'c_f*' if kept else 'c_fn']):
                    self.assertEqual('libC.so' in self.checked(['readelf','-d',output]).decode(),kept)

    def test_F740_dropped_first_weak_provider_is_not_rebound(self):
        a=self.shared('a','int weak_fn(void){return 1;}', ['-Wl,-soname,libA.so'])
        b=self.shared('b','int weak_fn(void){return 2;} int bfn(void){return 5;}', ['-Wl,-soname,libB.so'])
        obj=self.obj('client','.text\n.globl _start\n.weak weak_fn\n_start: mov $weak_fn,%eax\ncall bfn\nret\n')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj,a,b],['--as-needed']):
                symbols=self.checked(['readelf','--dyn-syms','--wide',output]).decode()
                rows=[row for row in symbols.splitlines() if row.endswith(' weak_fn')]
                if rows:self.assertIn('WEAK',rows[0])
                data=elf(output)['sections']['.text'][1]
                self.assertEqual(struct.unpack_from('<I',data,1)[0] == 0,mode=='ld.lld')

    def test_F740_pic_weak_got_retains_loader_binding(self):
        a=self.shared('a','int weak_fn(void){return 1;}', ['-Wl,-soname,libA.so'])
        b=self.shared('b','int weak_fn(void){return 2;} int bfn(void){return 5;}', ['-Wl,-soname,libB.so'])
        obj=self.obj('client','.text\n.globl _start\n.weak weak_fn\n_start: mov weak_fn@GOTPCREL(%rip),%rax\ncall bfn\nret\n')
        for output in self.images('ld.lld',[obj,a,b],['--as-needed']):
            self.assertIn('weak_fn',self.checked(['readelf','-rW',output]).decode())

    def test_F931_excluded_definitions_do_not_conflict_in_final_link(self):
        kept=self.obj('kept','.text\n.globl foo\nfoo: ret\n')
        excluded=self.obj('excluded','.section .text.ex,"axe"\n.globl foo\nfoo: ret\n')
        unique=self.obj('unique','.section .text.ex,"axe"\n.globl only\nonly: ret\n')
        for mode in ['bald','ld.lld']:
            for objects in [[kept,excluded],[excluded,kept]]:
                for flags in [['-e','foo'],['-shared']]:self.images(mode,objects,flags)
                self.images(mode,objects,['-r'],False)
            for output in self.images(mode,[unique],['-r']):
                self.assertIn('.text.ex',elf(output)['sections'])

    def test_F760_encapsulation_keeps_whole_merge_section(self):
        obj=self.obj('merge','.text\n.globl _start\n_start: lea __start_mystr(%rip),%rax\nlea __stop_mystr(%rip),%rdx\nret\n.section mystr,"aMS",@progbits,1\n.asciz "alpha"\n.asciz "beta"\n')
        for mode in ['bald','ld.lld']:
            for gc in [[],['-z','nostart-stop-gc'],['-z','start-stop-gc']]:
                success=gc==['-z','nostart-stop-gc'] or (mode=='bald' and not gc)
                for output in self.images(mode,[obj],['--gc-sections',*gc],success):
                    self.assertEqual(elf(output)['sections'].get('mystr',(None,b''))[1],b'alpha\0beta\0' if mode=='bald' else b'')
        dead=self.obj('dead','.text\n.globl _start\n_start: ret\n.section .text.dead,"ax"\nlea __start_mystr(%rip),%rax\nret\n.section mystr,"aMS",@progbits,1\n.asciz "alpha"\n')
        for output in self.images('bald',[dead],['--gc-sections']):
            self.assertFalse(elf(output)['sections'].get('mystr',(None,b''))[1])

    def test_F934_script_provided_marker_keeps_input_section(self):
        obj=self.obj('marker','.section scnfoo,"aw",@progbits\n.quad 7\n.text\n.globl _start\n_start: mov __start_scnfoo(%rip),%rax\nret\n')
        script=self.root/'script.ld'
        script.write_text('ENTRY(_start)\nSECTIONS { . = 0x10000; .text : { *(.text) } PROVIDE(__start_scnfoo = .); scnfoo : { *(scnfoo) } PROVIDE(__stop_scnfoo = .); }')
        for mode in ['bald','ld.lld']:
            for output in self.images(mode,[obj],['--gc-sections','-T',script]):
                self.assertEqual(bool(elf(output)['sections'].get('scnfoo',(None,b''))[1]),mode=='bald')


if __name__ == '__main__':
    unittest.main()
