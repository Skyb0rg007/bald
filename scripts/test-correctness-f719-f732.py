#!/usr/bin/env python3
"""Reference and output regressions for weak TLS, image bounds and dynamic metadata.

Usage: test-correctness-f719-f732.py PATH/TO/BALD [unittest selectors]
The binary can be universal; these tests select each personality by argv[0].
"""
from pathlib import Path
import os
import shutil
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


def pe_image(path):
    data = path.read_bytes()
    start = struct.unpack_from('<I', data, 60)[0]
    opt = start+24
    wide = struct.unpack_from('<H', data, opt)[0] == 0x20b
    base = struct.unpack_from('<Q' if wide else '<I', data, opt+(24 if wide else 28))[0]
    count = struct.unpack_from('<H', data, start+6)[0]
    size = struct.unpack_from('<H', data, start+20)[0]
    sections = {}
    for i in range(count):
        name, extent, rva, raw, at = struct.unpack_from('<8sIIII', data, opt+size+i*40)
        sections[name.rstrip(b'\0').decode()] = (rva, extent, data[at:at+raw])
    def word(address):
        for rva, _, content in sections.values():
            offset = address-base-rva
            if 0 <= offset <= len(content)-8:
                return struct.unpack_from('<Q', content, offset)[0]
        raise AssertionError(f'VA {address:x} outside initialized image')
    return base, sections, word


class Repairs(Audit):
    def successful(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def test_F716_gc_roots_follow_the_personality(self):
        sections = [('.init.x', '@progbits'), ('.fini.x', '@progbits'),
                    ('.fini_array.5', '@progbits'), ('.preinit_array.5', '@progbits'),
                    ('.init_array.5', '@progbits'), ('.tm_clone_table', '@progbits'),
                    ('.stapsdt.base', '@progbits'), ('myinit', '@init_array'),
                    ('myfini', '@fini_array'), ('myinit', '@preinit_array'),
                    ('.jcr', '@progbits'), ('.init', '@progbits'), ('.ctors.5', '@progbits')]
        for index, (name, kind) in enumerate(sections):
            with self.subTest(name=name, kind=kind):
                obj = self.obj('root'+str(index), f'.globl _start\n_start: ret\n.section {name},"aw",{kind}\n.globl marker\nmarker: .quad 0\n')
                for flavor in ['bald', 'ld.lld']:
                    answers = []
                    for reference in [True, False]:
                        image = self.successful(flavor, [obj], ['-static', '--gc-sections'], reference)
                        answers.append(b' marker' in self.checked(['nm', image]))
                    self.assertEqual(*answers, (flavor, name, kind))
        grouped = self.obj('group', '''.globl _start
_start: ret
.section .text.grp,"axG",@progbits,grp,comdat
.globl gf
gf: ret
.section .note.grp,"aG",@note,grp,comdat
.long 4,4,1
.asciz "abc"
.long 0
''')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                for flags in [[], ['--defsym=alias=_start']]:
                    image = self.successful(flavor, [grouped], ['-static', '--gc-sections', *flags], reference)
                    self.assertNotIn(b' gf', self.checked(['nm', image]))

    def test_F718_arm_workaround_defaults(self):
        obj = self.obj('arm1176', '''.syntax unified
.arch armv6k
.eabi_attribute Tag_CPU_arch, 9
.thumb
.globl _start
.thumb_func
_start: bl armfn
bx lr
.arm
.globl armfn
.type armfn,%function
armfn: bx lr
''', 'armv6k-linux-gnueabi')
        for flags in [[]]:
            images = [elf(self.successful('ld.lld', [obj], flags, reference)) for reference in [True, False]]
            # Compare the caller's BL/BLX opcode, independent of image base.
            first = [image['sections']['.text'][1][:2] for image in images]
            self.assertEqual(*first)
        a8 = self.obj('a8', '''.syntax unified
.arch armv7-a
.thumb
.section .text.a,"ax",%progbits
.p2align 12
.globl _start,tgt
.type tgt,%function
.thumb_func
_start:
tgt: nop.w
.space 0xff6
nop.w
b.w tgt
bx lr
''', 'armv7a-linux-gnueabihf')
        images = [elf(self.successful('ld.lld', [a8], [], reference)) for reference in [True, False]]
        self.assertEqual(images[0]['sections']['.text'][1], images[1]['sections']['.text'][1])
        be = self.obj('be-a8', '.syntax unified\n.arch armv7-a\n.globl _start\n_start: bx lr\n', 'armebv7a-linux-gnueabihf')
        for reference in [True, False]:
            result, _ = self.link('ld.lld', [be], ['--be8', '--fix-cortex-a8'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'big endian', result.stderr)

    def test_F719_weak_tls_resolver_is_an_ordinary_weak_symbol(self):
        for name in ['__tls_get_addr', '___tls_get_addr']:
            obj = self.obj(name, f'''.globl _start
_start: ret
.weak {name}
.data
.quad {name}
''')
            for flavor in ['bald', 'ld.lld']:
                for mode in ['-static', '-pie']:
                    for reference in [True, False]:
                        image = self.successful(flavor, [obj], [mode], reference)
                        parsed = elf(image)
                        self.assertEqual(parsed['sections']['.data'][1], bytes(8))

    def test_F717_gnu_direct_weak_reference_binds_the_got_to_zero(self):
        provider = self.obj('library', '.globl provided\nprovided: ret\n')
        library = self.successful('ld.lld', [provider], ['-shared'], True, 'libprovided.so')
        for direct in ['', 'movl $wk,%eax\n', '.data\n.quad wk\n.text\n']:
            obj = self.obj('weak', '.weak wk\n.globl _start\n_start:\n'+direct+'movq wk@GOTPCREL(%rip),%rax\nret\n')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    image = self.successful(flavor, [obj, library], ['-no-pie'], reference)
                    relocs = self.checked(['readelf', '-rW', image])
                    self.assertEqual(b'GLOB_DAT' in relocs, flavor == 'ld.lld' or not direct or '.data' in direct, (flavor, reference, direct, relocs))

    def test_F720_reserved_names_are_target_specific(self):
        for name in ['__exidx_start', '__exidx_end', '_SDA_BASE_', '.TOC.', '__global_pointer$',
                     '__dso_handle', '_TLS_MODULE_BASE_']:
            obj = self.obj('reserved', f'.globl _start\n_start: ret\n.data\n.quad {name}\n')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, _ = self.link(flavor, [obj], ['-static'], reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'ld.lld' and name in ['__dso_handle', '_TLS_MODULE_BASE_'], (name, flavor, reference, result.stderr))

    def test_F721_gnu_default_script_bounds(self):
        configurations = [
            ('x86_64-linux-gnu', 'ld', 8, ['__tdata_start']),
            ('aarch64-linux-gnu', 'aarch64-linux-gnu-ld', 8,
             ['__tdata_start', '__data_start', '__bss_start__', '__bss_end__', '_bss_end__', '__end__']),
            ('armv7a-linux-gnueabihf', 'arm-linux-gnueabihf-ld', 4,
             ['__tdata_start', '__data_start', '__bss_start__', '__bss_end__', '_bss_end__', '__end__']),
            ('riscv64-linux-gnu', 'riscv64-linux-gnu-ld', 8,
             ['__tdata_start', '__DATA_BEGIN__', '__SDATA_BEGIN__', '__BSS_END__']),
            ('powerpc-linux-gnu', 'powerpc-linux-gnu-ld', 4,
             ['__tdata_start', '__sbss_start', '___sbss_start', '__sbss_end', '___sbss_end']),
        ]
        for target, gnu, width, names in configurations:
            word = '.quad' if width == 8 else '.long'
            source = '.globl _start\n_start: .byte 0\n.data\n'+word+' '+','.join(names)+'\n.bss\n.zero 16\n'
            source += '.section .tdata,"awT",@progbits\n'+word+' 1\n'
            if 'riscv' in target:
                source += '.section .sdata,"aw",@progbits\n'+word+' 1\n'
            if 'powerpc' in target:
                source += '.section .sbss,"aw",@nobits\n.zero 8\n'
            if target.startswith('arm'):
                source = source.replace('@progbits', '%progbits')
            obj = self.obj('bounds', source, target)
            for reference in [True, False]:
                if reference:
                    image = self.root/'gnu.out'
                    self.checked([gnu, '-static', obj, '-o', image])
                else:
                    image = self.successful('bald', [obj], ['-static'])
                parsed = elf(image)
                values = struct.unpack_from(parsed['endian']+str(len(names))+('Q' if width == 8 else 'I'), parsed['sections']['.data'][1])
                for name, value in zip(names, values):
                    if 'tdata' in name:
                        section, end = '.tdata', False
                    elif name in ['__data_start', '__DATA_BEGIN__']:
                        section, end = '.data', False
                    elif name == '__SDATA_BEGIN__':
                        section, end = '.sdata', False
                    else:
                        section, end = ('.sbss' if 'sbss' in name else '.bss'), 'end' in name.lower()
                    header = parsed['sections'][section][0]
                    expected = header[3] + (header[5] if end else 0)
                    self.assertEqual(value, expected, (target, name, reference))

    def test_F722_large_data_does_not_move_edata(self):
        obj = self.obj('large', '''.globl _start
_start: ret
.data
.quad 1
.quad _edata, edata, __bss_start
.bss
.zero 64
.section .lbss,"awl",@nobits
.zero 4096
.section .ldata,"awl",@progbits
.quad 7
''')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                parsed = elf(self.successful(flavor, [obj], ['-static'], reference))
                header, data = parsed['sections']['.data']
                self.assertEqual(struct.unpack_from('<QQQ', data, 8), (header[3]+header[5],)*3)

    def pe_link(self, mode, objects, reference=False, flags=()):
        if mode == 'lld-link':
            return self.successful(mode, objects, ['/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console', *flags], reference)
        options = ['-m', 'i386pep', '-e', 'mainCRTStartup', '--subsystem', 'console', *flags]
        if mode == 'gnu-pe' and reference:
            image = self.root/'gnu.exe'
            self.checked(['x86_64-w64-mingw32-ld', *options, *objects, '-o', image])
            return image
        return self.successful('bald' if mode == 'gnu-pe' else mode, objects, options, reference)

    def test_F723_weak_pe_linker_symbols_precede_fallbacks(self):
        names = ['__ImageBase', '__CTOR_LIST__', '__DTOR_LIST__', '__RUNTIME_PSEUDO_RELOC_LIST__']
        for mode in ['lld-link', 'ld.lld', 'gnu-pe']:
            selected = (names if mode != 'lld-link' else names[:1]) + (['__data_start__', '__major_os_version__'] if mode == 'gnu-pe' else [])
            source = self.root/'weak.c'
            source.write_text(''.join(f'extern char {name} __attribute__((weak));\n' for name in selected)
                              +'void *v[]={'+','.join('&'+name for name in selected)+'};\nint mainCRTStartup(void){return 0;}\n')
            obj = self.root/'weak.obj'
            self.checked(['clang', '--target=x86_64-windows-msvc', '-c', source, '-o', obj])
            for reference in [True, False]:
                image = self.pe_link(mode, [obj], reference)
                base, sections, word = pe_image(image)
                values = struct.unpack_from('<'+str(len(selected))+'Q', sections['.data'][2])
                self.assertEqual(values[0], base, (mode, reference))
                for address in values[1:3]:
                    self.assertGreaterEqual(address, base, (mode, reference))
                    self.assertEqual(word(address), (1 << 64)-1)
                if len(values) > 3:
                    self.assertGreaterEqual(values[3], base)
                if mode == 'gnu-pe':
                    self.assertEqual(values[-2], base+sections['.data'][0])
                    self.assertGreater(values[-1], 0)

    def test_F724_mingw_data_and_bss_contribution_bounds(self):
        obj = self.obj('data-bounds', '''.text
.globl mainCRTStartup
mainCRTStartup: ret
.data
.quad 1
.quad __data_start__, __data_end__, __bss_start__, __bss_end__
.bss
.zero 24
''', 'x86_64-windows-gnu')
        for mode, flags in [('ld.lld', []), ('lld-link', ['-lldmingw'])]:
            for reference in [True, False]:
                base, sections, _ = pe_image(self.pe_link(mode, [obj], reference, flags))
                address = base+sections['.data'][0]
                values = struct.unpack_from('<4Q', sections['.data'][2], 8)
                self.assertEqual(values, (address, address+40, address+40, address+64), (mode, reference))
        source = self.root/'common.c'
        source.write_text('int common[6]; extern char __bss_start__,__bss_end__; void *v[]={&__bss_start__,&__bss_end__,common}; int mainCRTStartup(void){return 0;}')
        common = self.root/'common.obj'
        self.checked(['clang', '--target=x86_64-windows-gnu', '-fcommon', '-c', source, '-o', common])
        for reference in [True, False]:
            base, sections, _ = pe_image(self.pe_link('ld.lld', [common], reference))
            address = base+sections['.data'][0]
            self.assertEqual(struct.unpack_from('<3Q', sections['.data'][2]), (address+24, address+56, address+32))

    def test_F725_gnu_empty_iat_and_etext(self):
        for name in ['etext', '__IAT_start__', '__IAT_end__']:
            obj = self.obj('empty-iat', f'.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad {name}\n', 'x86_64-windows-gnu')
            for reference in [True, False]:
                base, sections, _ = pe_image(self.pe_link('gnu-pe', [obj], reference))
                pointer = struct.unpack_from('<Q', sections['.data'][2])[0]
                if name == 'etext':
                    expected = base+sections['.text'][0]+sections['.text'][1]
                else:
                    expected = base+sections['.idata'][0]+sections['.idata'][1]
                self.assertEqual(pointer, expected, (name, reference))
    @unittest.skipUnless(os.environ.get('BALD_REFERENCE_GNU_PE32') or shutil.which('i686-w64-mingw32-ld'), 'requires GNU PE32 reference linker')
    def test_F725_i386_empty_iat(self):
        obj = self.obj('iat32', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.long __IAT_start__,__IAT_end__\n', 'i686-windows-gnu')
        reference = self.root/'iat32-ref.exe'
        self.checked([os.environ.get('BALD_REFERENCE_GNU_PE32') or shutil.which('i686-w64-mingw32-ld'), '-m', 'i386pe', '-e', 'mainCRTStartup', obj, '-o', reference])
        candidate = self.successful('bald', [obj], ['-m', 'i386pe', '-e', 'mainCRTStartup'])
        for image in [reference, candidate]:
            base, sections, _ = pe_image(image)
            value = base+sections['.idata'][0]+sections['.idata'][1]
            self.assertEqual(struct.unpack_from('<2I', sections['.data'][2]), (value, value))

    def test_F723_F730_retained_synthetic_bindings(self):
        source = self.root/'retained.s'
        source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.weak __ImageBase\n.data\n.quad __ImageBase,__imp___guard_flags\n.long 1\n')
        obj = self.root/'retained.obj'
        flags = ['/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console', '-lldmingw']
        for value in [1, 2]:
            source.write_text(source.read_text().replace(f'.long {value-1}', f'.long {value}'))
            self.checked(['clang', '--target=x86_64-windows-msvc', '-c', source, '-o', obj])
            self.compare('lld-link', [obj], flags)
            image, _ = self.compare('lld-link', [obj], flags)
            base, sections, word = pe_image(image)
            image_base, slot = struct.unpack_from('<2Q', sections['.data'][2])
            self.assertEqual(image_base, base)
            self.assertEqual(word(slot), 0)

    def test_F730_local_imports_of_synthetic_symbols(self):
        for name in ['__ImageBase', '__guard_flags', '__enclave_config', '__CTOR_LIST__', '__RUNTIME_PSEUDO_RELOC_LIST__']:
            obj = self.obj('local-import', f'.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad __imp_{name}\n', 'x86_64-windows-msvc')
            for reference in [True, False]:
                image = self.pe_link('lld-link', [obj], reference, ['-lldmingw'])
                base, sections, word = pe_image(image)
                slot = struct.unpack_from('<Q', sections['.data'][2])[0]
                self.assertGreaterEqual(slot, base)
                address = word(slot)
                if name == '__ImageBase':
                    self.assertEqual(address, base)
                elif name in ['__guard_flags', '__enclave_config']:
                    self.assertEqual(address, 0)
                else:
                    self.assertGreaterEqual(address, base)

    def test_F729_pic_linker_names_are_not_synthesized(self):
        for mode, name, succeeds in [('-pie', '__global_base', False),
                                      ('-shared', '__global_base', False),
                                      ('-shared', '__data_end', False),
                                      ('-pie', '__data_end', True)]:
            source = self.root/'pic.c'
            source.write_text(f'extern char {name}; __attribute__((export_name("get"))) void *get(void){{return &{name};}}')
            obj = self.root/'pic.o'
            self.checked(['clang', '--target=wasm32', '-fPIC', '-O1', '-c', source, '-o', obj])
            for reference in [True, False]:
                result, _ = self.link('wasm-ld', [obj], [mode, '--experimental-pic', '--no-entry'], reference=reference)
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                if not succeeds:
                    self.assertIn(name.encode(), result.stderr)
                # import-dynamic must keep the unresolved name as a GOT import.
                if not succeeds:
                    image = self.successful('wasm-ld', [obj], [mode, '--experimental-pic', '--no-entry',
                                            '--unresolved-symbols=import-dynamic'], reference)
                    self.assertIn(b'GOT.mem', image.read_bytes())
                    self.assertIn(name.encode(), image.read_bytes())

    def test_F726_synthetic_section_boundaries(self):
        flags = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-no_fixup_chains', '-dylib']
        provider = self.obj('provider', '.text\n.globl _foo,dyld_stub_binder\n_foo: ret\ndyld_stub_binder: ret\n.section __DATA,__thread_data,thread_local_regular\n_tls_data: .quad 1\n.section __DATA,__thread_vars,thread_local_variables\n.globl _tls\n_tls: .quad 0,0,_tls_data\n', 'arm64-apple-macos13')
        library = self.successful('ld64.lld', [provider], [*flags, '-install_name', '/libprovider.dylib'], True, 'provider.dylib')
        source = self.root/'consumer.c'
        source.write_text('extern void foo(void); int main(void){foo();return 0;}')
        consumer = self.root/'consumer.o'
        self.checked(['clang', '--target=arm64-apple-macos13', '-c', '-O1', source, '-o', consumer])
        boundaries = [('__TEXT', '__stubs'), ('__DATA_CONST', '__got'),
                      ('__TEXT', '__unwind_info'), ('__DATA', '__thread_ptrs')]
        text = '.text\n.globl _access\n_access:\n adrp x0, _foo@GOTPAGE\n ldr x0, [x0, _foo@GOTPAGEOFF]\n adrp x0, _tls@TLVPPAGE\n ldr x0, [x0, _tls@TLVPPAGEOFF]\n ret\n.data\n.globl _bounds\n_bounds:\n'
        for segment, section in boundaries:
            text += f'.quad section$start${segment}${section}, section$end${segment}${section}\n'
        bound = self.obj('bounds', text, 'arm64-apple-macos13')
        for reference in [True, False]:
            image = self.successful('ld64.lld', [consumer, bound, library], flags, reference)
            parsed = macho(image)
            address, _, _, data = parsed['sections'][('__DATA', '__data')]
            offset = parsed['symbols']['_bounds'][3] - address
            for i, key in enumerate(boundaries):
                start, size, _, _ = parsed['sections'][key]
                self.assertEqual(struct.unpack_from('<QQ', data, offset+16*i), (start, start+size), key)

    def test_F727_input_header_definitions_conflict(self):
        for name in ['___dso_handle', '__mh_execute_header']:
            obj = self.obj(name, f'.text\n.globl _main\n_main: ret\n.data\n.globl {name}\n{name}: .quad {name}\n', 'arm64-apple-macos13')
            for reference in [True, False]:
                result, _ = self.link('ld64.lld', [obj], ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-static'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'duplicate symbol', result.stderr)
                self.assertIn(name.encode(), result.stderr)

    def test_F728_wasm_synthetic_kind_collisions(self):
        caller = self.root/'caller.c'
        caller.write_text('__attribute__((export_name("call"))) int call(int(*f)(void)){return f();}')
        callobj = self.root/'caller.o'
        self.checked(['clang', '--target=wasm32', '-c', '-O1', caller, '-o', callobj])
        for name in ['__stack_pointer', '__indirect_function_table']:
            source = self.root/'collision.c'
            source.write_text(f'int {name}=7;')
            obj = self.root/'collision.o'
            self.checked(['clang', '--target=wasm32', '-c', source, '-o', obj])
            for reference in [True, False]:
                result, _ = self.link('wasm-ld', [callobj, obj], ['--no-entry'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'symbol type mismatch', result.stderr)
                self.assertIn(name.encode(), result.stderr)

    def test_F731_weak_version_requirements(self):
        provider = self.obj('provider', '.globl wk,st\n.type wk,@function\n.type st,@function\nwk: ret\nst: ret\n')
        script = self.root/'versions.map'
        script.write_text('V1 { global: wk; }; V2 { global: st; };')
        library = self.successful('ld.lld', [provider], ['-shared', '-soname', 'libv.so',
                                  '--version-script', script], True, 'libv.so')
        for strong in [False, True]:
            obj = self.obj('consumer', f'''.globl _start
_start: call st
ret
{'.globl' if strong else '.weak'} wk
.data
.quad wk
''')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    image = self.successful(flavor, [obj, library], ['-pie'], reference)
                    versions = self.checked(['readelf', '-V', image]).decode()
                    line = next(line for line in versions.splitlines() if 'Name: V1 ' in line)
                    self.assertIn('Flags: WEAK' if flavor == 'ld.lld' and not strong else 'Flags: none', line)

    def test_F732_gnu_rejects_pie_as_a_library(self):
        obj = self.obj('pie', '.globl _start,foo\n_start: ret\nfoo: ret\n')
        pie = self.successful('ld.lld', [obj], ['-pie', '--export-dynamic'], True, 'provider.pie')
        consumer = self.obj('consumer', '.globl use\nuse: jmp foo\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, _ = self.link(flavor, [consumer, pie], ['-shared'], reference=reference)
                self.assertEqual(result.returncode == 0, flavor == 'ld.lld', result.stderr)
                if flavor == 'bald':
                    self.assertIn(b'cannot use executable file', result.stderr)
        # The DF_1_PIE check must not reject real shared objects.
        dso = self.successful('ld.lld', [obj], ['-shared'], True, 'real.so')
        self.successful('bald', [consumer, dso], ['-shared'])


if __name__ == '__main__':
    unittest.main()
