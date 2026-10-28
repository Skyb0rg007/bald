#!/usr/bin/env python3
"""Original PE witnesses F1146-48, F1165-70 and F1173-74, with LLD controls."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()

class PE(Audit):
    target = 'x86_64-pc-windows-msvc'
    base = ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0']

    def write(self, name, text):
        path = self.root / name
        path.write_text(text)
        return path

    def cobj(self, name, source, lto=False, target=None, flags=()):
        src = self.write(name + '.c', source)
        out = self.root / (name + '.obj')
        self.checked(['clang', '--target=' + (target or self.target), '-O2', '-c',
                      *(['-flto'] if lto else []), *flags, src, '-o', out])
        return out

    def image_return(self, path):
        """Execute the small integer-return fixture's x86 control flow independently."""
        data = path.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        entry = struct.unpack_from('<I', data, pe + 40)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        def offset(rva):
            for i in range(count):
                size, base, raw_size, raw = struct.unpack_from('<4I', data, table + i*40 + 8)
                if base <= rva < base + min(size, raw_size): return raw + rva - base
            self.fail(f'unbacked RVA {rva:#x}')
        pc, value, calls = entry, 0, []
        for _ in range(200):
            at = offset(pc)
            op = data[at]
            if op == 0xb8:
                value = struct.unpack_from('<I', data, at + 1)[0]; pc += 5
            elif data[at:at+2] == b'\x31\xc0': value = 0; pc += 2
            elif op in [0xe8, 0xe9]:
                if op == 0xe8: calls.append(pc + 5)
                pc += 5 + struct.unpack_from('<i', data, at + 1)[0]
            elif op == 0xc3:
                if not calls: return value
                pc = calls.pop()
            elif data[at:at+2] == b'\x83\xc0': value = (value + data[at+2]) & 0xffffffff; pc += 3
            elif op == 0x05: value = (value + struct.unpack_from('<I', data, at+1)[0]) & 0xffffffff; pc += 5
            elif data[at:at+3] in [b'\x48\x83\xec', b'\x48\x83\xc4']: pc += 4
            elif op in [0x50, 0x51, 0x58, 0x59, 0x90]: pc += 1
            else: self.fail(f'fixture interpreter unknown opcode {data[at:at+12].hex()} at {pc:#x}')
        self.fail('fixture did not terminate')

    def link_ok(self, objects, flags=(), flavor='lld-link', reference=False, output='out.exe', warm=False):
        result, out = self.link(flavor, objects, [*(self.base if flavor == 'lld-link' else ['-m', 'i386pep', '-e', 'mainCRTStartup', '--subsystem', 'console']), *flags],
                                output=output, reference=reference, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result, out

    def test_F1146_GNU_IR_dllexports(self):
        obj = self.cobj('export', '__declspec(dllexport) int ex1(int x){return x+1;} __declspec(dllexport) int exdata=5;', lto=True, target='x86_64-w64-mingw32')
        entry = self.cobj('entry', 'int DllMainCRTStartup(void*a,unsigned b,void*c){return 1;}', target='x86_64-w64-mingw32')
        for flavor, reference in [('bald', False), ('ld.lld', False), ('ld.lld', True)]:
            result, out = self.link(flavor, [obj, entry], ['-m', 'i386pep', '--shared', '-e', 'DllMainCRTStartup'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            exports = self.checked(['llvm-readobj', '--coff-exports', out]).decode()
            self.assertIn('Name: ex1', exports); self.assertIn('Name: exdata', exports)

    def test_F1147_absent_Go_INSERT_and_PE_targets(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 42;}')
        fragment = self.write('go.ld', 'OUTPUT_FORMAT(pei-x86-64)\nOUTPUT_ARCH(i386:x86-64)\nSECTIONS { .debug_gdb_scripts BLOCK(__section_alignment__) (NOLOAD) : { *(.debug_gdb_scripts) } } INSERT AFTER .debug_types;')
        result, out = self.link_ok([obj], ['-T', fragment], flavor='bald')
        self.assertEqual(self.image_return(out), 42)
        ref = self.root / 'gnu-reference.exe'
        self.checked(['x86_64-w64-mingw32-ld', '-e', 'mainCRTStartup', '-T', fragment, obj, '-o', ref])
        self.assertEqual(self.image_return(ref), 42)
        # A live matching input must never be silently ignored.
        debug = self.obj('debug', '.section .debug_gdb_scripts,"dr"\n.byte 1\n', self.target)
        result, _ = self.link('bald', [obj, debug], ['-m', 'i386pep', '-e', 'mainCRTStartup', '-T', fragment])
        self.assertNotEqual(result.returncode, 0); self.assertIn(b'matches input sections', result.stderr)
        implicit = self.write('implicit.a', f'OUTPUT_FORMAT(pei-x86-64)\nOUTPUT_ARCH(i386:x86-64)\nINPUT({obj})\n')
        _, out = self.link_ok([implicit], flavor='bald'); self.assertEqual(self.image_return(out), 42)
        wrong = self.write('wrong.ld', 'OUTPUT_FORMAT(elf64-x86-64)')
        result, _ = self.link('bald', [obj], ['-m', 'i386pep', '-e', 'mainCRTStartup', '-T', wrong])
        self.assertNotEqual(result.returncode, 0); self.assertIn(b'PE linker-script target', result.stderr)
        # Changed explicit scripts invalidate a previously accepted retained link.
        self.link_ok([obj], ['-T', fragment], flavor='bald', warm=True)
        self.link_ok([obj], ['-T', fragment], flavor='bald', warm=True)
        fragment.write_text('SECTIONS { .text : { *(.text) } } INSERT AFTER .data;')
        result, _ = self.link('bald', [obj], ['-m', 'i386pep', '-e', 'mainCRTStartup', '-T', fragment], warm=True)
        self.assertNotEqual(result.returncode, 0); self.assertIn(b'matches input sections', result.stderr)

    def test_F1148_i386_direct_DLL_auto_import(self):
        dll = self.cobj('dll', '__declspec(dllexport) int dv=3;', target='i686-w64-mingw32')
        shared = self.root/'data.dll'
        self.checked(['i686-w64-mingw32-ld', '--shared', dll, '-o', shared, '-e', '0'])
        obj = self.obj('reader', '.text\n.globl _start\n_start: movl _dv,%eax\nret\n.globl __pei386_runtime_relocator\n__pei386_runtime_relocator:ret\n', 'i686-windows-gnu')
        for reference in [False, True]:
            result, out = self.link('ld.lld', [obj, shared], ['-m', 'i386pe', '-e', '_start'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            imports = self.checked(['llvm-readobj', '--coff-imports', out]).decode()
            self.assertIn('Symbol: dv ', imports)
            self.assertNotIn(b'Resolving _dv by linking to _dv', result.stderr)

    def test_F1165_input_identity_and_resources(self):
        obj = self.cobj('main', 'int mainCRTStartup(void){return 42;}')
        alias = self.root/'symlink.obj'; alias.symlink_to(obj)
        hard = self.root/'hard.obj'; os.link(obj, hard)
        long_dir=self.root
        for i in range(6): long_dir=long_dir/(str(i)+'x'*90)
        long_dir.mkdir(parents=True); long_alias=long_dir/'long.obj'; os.link(obj,long_alias)
        res = self.root/'a.res'; rc = self.write('a.rc', '1 VERSIONINFO\nFILEVERSION 1,2,3,4\nBEGIN\nEND\n')
        self.checked(['llvm-rc', '/FO', res, rc])
        lib = self.root/'main.lib'; self.checked(['llvm-lib', obj, '/out:' + str(lib)])
        for reference in [False, True]:
            for extra in [alias, hard, long_alias, self.root/'..'/self.root.name/obj.name]:
                _, out = self.link_ok([obj, extra, res, res], reference=reference)
                self.assertEqual(self.image_return(out), 42)
            _, out = self.link_ok([lib, lib], ['/include:mainCRTStartup'], reference=reference)
            self.assertEqual(self.image_return(out), 42)
        # Distinct files containing identical bytes must retain duplicate diagnostics.
        copy = self.root/'copy.obj'; copy.write_bytes(obj.read_bytes())
        result, _ = self.link('lld-link', [obj, copy], self.base)
        self.assertNotEqual(result.returncode, 0); self.assertIn(b'duplicate symbol', result.stderr)
        self.assertIn(str(obj).encode(), result.stderr); self.assertIn(str(copy).encode(), result.stderr)

    def test_F1166_live_local_in_losing_COMDAT(self):
        a = self.obj('a', '.section .text$cf,"xr",discard,cf\n.globl cf\ncf:movl $1,%eax\nret\n.text\n.globl mainCRTStartup\nmainCRTStartup:call cf\nret\n', self.target)
        b = self.obj('b', '.section .text$cf,"xr",discard,cf\n.globl cf\ncf:movl $2,%eax\nlocalinner:movl $3,%eax\nret\n.text\n.globl other\nother:call localinner\nret\n', self.target)
        for reference in [False, True]:
            result, _ = self.link('lld-link', [a,b], [*self.base, '/include:other'], reference=reference)
            self.assertNotEqual(result.returncode, 0); self.assertIn(b'discarded section', result.stderr)
            self.link_ok([a,b], ['/include:other', '-lldmingw'], reference=reference)

    def test_F1168_map_collision_warning(self):
        obj = self.cobj('main', 'int mainCRTStartup(void){return 0;}')
        for reference in [False, True]:
            result, _ = self.link('lld-link', [obj], [*self.base, '/map', '/lldmap', '/WX'], reference=reference)
            self.assertNotEqual(result.returncode, 0); self.assertIn(b'/lldmap and /map have the same output file', result.stderr)
            result, out = self.link_ok([obj], ['/map', '/lldmap'], reference=reference)
            self.assertIn(b'/lldmap and /map have the same output file', result.stderr)
            text = out.with_suffix('.map').read_text()
            self.assertIn('Publics by Value', text)

    def test_F1168_pdbaltpath_warning(self):
        obj = self.cobj('main', 'int mainCRTStartup(void){return 0;}', flags=['-g'])
        for reference in [False, True]:
            result, _ = self.link('lld-link', [obj], [*self.base, '/debug', '/pdbaltpath:%FOO%', '/WX'], reference=reference)
            self.assertNotEqual(result.returncode, 0); self.assertIn(b'keeping %FOO% as literal', result.stderr)
            self.link_ok([obj], ['/debug', '/pdbaltpath:%_PDB%'], reference=reference)

    def test_F1168_merge_warning(self):
        obj = self.cobj('main', 'int mainCRTStartup(void){return 0;}')
        for reference in [False, True]:
            result, _ = self.link('lld-link', [obj], [*self.base, '/merge:.bss=.rdata', '/WX'], reference=reference)
            self.assertNotEqual(result.returncode, 0); self.assertIn(b'.bss=.data: already merged into .rdata', result.stderr)

    def test_F1168_mingw_alignment_warning(self):
        obj = self.cobj('main', 'int mainCRTStartup(void){return 0;}')
        for reference in [False, True]:
            result, _ = self.link('ld.lld', [obj], ['-m','i386pep','-e','mainCRTStartup','--section-alignment','0x2000','--fatal-warnings'], reference=reference)
            self.assertNotEqual(result.returncode, 0); self.assertIn(b'/align specified without /driver', result.stderr)

    def test_F1168_narrow_pseudo_relocation_warning(self):
        dll = self.cobj('dll', '__declspec(dllexport) int arr[2]={3,4};', target='x86_64-w64-mingw32')
        result, shared = self.link('lld-link', [dll], ['/dll','/noentry','/nodefaultlib'])
        self.assertEqual(result.returncode,0,result.stderr.decode()); shared.rename(self.root/'arr.dll'); shared=self.root/'arr.dll'
        obj = self.obj('reader', '.text\n.globl mainCRTStartup\nmainCRTStartup:mov arr(%rip),%eax\nret\n.globl _pei386_runtime_relocator\n_pei386_runtime_relocator:ret\n','x86_64-windows-gnu')
        for reference in [False, True]:
            result, _ = self.link('ld.lld',[obj,shared],['-m','i386pep','-e','mainCRTStartup','--fatal-warnings'],reference=reference)
            self.assertNotEqual(result.returncode,0); self.assertIn(b'too narrow (only 32 bits wide)',result.stderr)

    def test_F1169_wholearchive_bitcode_once(self):
        obj = self.cobj('export', 'int unused_b(void){return 5;} __declspec(dllexport) int exp_b(void){return 6;} int strong_b=3;', lto=True)
        archive = self.root/'bit.lib'; self.checked(['llvm-lib', obj, '/out:' + str(archive)])
        main = self.cobj('entry','int mainCRTStartup(void){return 42;}')
        for reference in [False, True]:
            for extra in [[f'/wholearchive:{archive}'], ['/wholearchive', archive], [f'/wholearchive:{archive}', archive]]:
                _, out = self.link_ok([main], extra, reference=reference)
                self.assertEqual(self.image_return(out),42)
                self.assertIn(b'Name: exp_b',self.checked(['llvm-readobj','--coff-exports',out]))

    def test_F1170_force_multiple_IR_native_order(self):
        for first_ir in [False,True]:
            first=self.cobj('first'+str(first_ir),'int dupf(void){return 2;}',lto=first_ir,flags=['-O0'])
            second=self.cobj('second'+str(first_ir),'int dupf(void){return 1;} int mainCRTStartup(void){return dupf();}',lto=not first_ir,flags=['-O0'])
            for reference in [False,True]:
                result,out=self.link_ok([first,second],['/force:multiple'],reference=reference)
                self.assertIn(b'duplicate symbol',result.stderr)
                self.assertEqual(self.image_return(out),2, f"first_ir={first_ir} reference={reference} {result.stderr!r}")

    def test_F1173_wrap_IR_native_archive_fixed_point(self):
        main=self.cobj('entry','int bar(void); int mainCRTStartup(void){return bar();}',target='x86_64-w64-mingw32')
        stub=self.cobj('stub','void __main(void){}',target='x86_64-w64-mingw32')
        for wrapper_ir in [False,True]:
            for impl_ir in [False,True]:
                wrapper=self.cobj('wrapper', 'int __real_bar(void); int __wrap_bar(void){return 100+__real_bar();}',lto=wrapper_ir,target='x86_64-w64-mingw32')
                impl=self.cobj('impl','int bar(void){return 7;}',lto=impl_ir,target='x86_64-w64-mingw32')
                for archive_wrapper in [False,True]:
                    for archive_impl in [False,True]:
                        wa=self.root/'wrapper.a'; ba=self.root/'impl.a'
                        self.checked(['llvm-ar','rcs',wa,wrapper]);self.checked(['llvm-ar','rcs',ba,impl])
                        for reference in [False,True]:
                            _,out=self.link_ok([main,stub,wa if archive_wrapper else wrapper,ba if archive_impl else impl],['--wrap=bar'],flavor='ld.lld',reference=reference)
                            self.assertEqual(self.image_return(out),107)

    def test_F1174_dead_IR_undefined_before_optimization(self):
        obj=self.cobj('missing','int missing(void);int dead_global(void){return missing();}int mainCRTStartup(void){return 42;}',lto=True)
        for reference in [False,True]:
            for flavor in ['lld-link','ld.lld']:
                flags=self.base if flavor=='lld-link' else ['-m','i386pep','-e','mainCRTStartup']
                result,_=self.link(flavor,[obj],flags,reference=reference)
                self.assertNotEqual(result.returncode,0);self.assertIn(b'missing',result.stderr)
            result,out=self.link_ok([obj],['/force:unresolved'],reference=reference)
            self.assertEqual(self.image_return(out),42)
            # A dead IR undefined under /force emits no warning, so /WX also links.
            self.link_ok([obj],['/force:unresolved','/WX'],reference=reference)
        # GNU --unresolved-symbols policy is honored by the MinGW spelling too.
        _,out=self.link_ok([obj],['--unresolved-symbols=ignore-all'],flavor='bald')
        self.assertEqual(self.image_return(out),42)

    def test_retained_changed_input_and_null(self):
        first = self.cobj('first', 'int dupf(void){return 2;}')
        second = self.cobj('second', 'int dupf(void){return 1;} int mainCRTStartup(void){return dupf();}', lto=True, flags=['-O0'])
        flags = [*self.base, '/force:multiple']
        for index, expected in enumerate([2, 2, 22, 22]):
            if index == 2:
                self.cobj('first', 'int dupf(void){return 22;}')
            image, diagnostics = self.compare('lld-link', [first, second], flags)
            self.assertEqual(self.image_return(image), expected)
            if index % 2: self.assertIn('null-link:', diagnostics)
        # Separate ordinary object proof gives a real unchanged-input null link.
        ordinary = self.cobj('ordinary', 'int mainCRTStartup(void){return 42;}')
        for index in range(2):
            image, diagnostics = self.compare('lld-link', [ordinary], self.base)
            self.assertEqual(self.image_return(image), 42)
            if index: self.assertIn('null-link:', diagnostics)

if __name__=='__main__':unittest.main()
