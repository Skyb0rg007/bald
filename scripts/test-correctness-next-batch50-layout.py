#!/usr/bin/env python3
"""F1186–F1237: partial ELF metadata, layout and ARM ABI contracts."""
import os
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_object, elf_symbols
from correctness_elf_support import Elf
from correctness_f1145 import source as unwind_source


class Layout(Audit):
    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return ['-T', path]

    def test_f1202_partial_variant_cc_survives_a_second_link(self):
        for target, directive in [('aarch64-linux-gnu', '.variant_pcs'),
                                  ('riscv64-linux-gnu', '.variant_cc')]:
            for binding in ['.globl', '.weak']:
                obj = self.obj('variant', f'{binding} vfn\n{directive} vfn\n.data\n.quad vfn\n', target=target)
                for flavor in ['bald', 'ld.lld']:
                    # Cross-target GNU references use the matching BFD linker.
                    for stage in [1, 2]:
                        image = self.linked(flavor, [obj], ['-r'], output=f'p{stage}.o')
                        symbol = Elf(image).symbols()['vfn']
                        self.assertEqual(symbol[4], 0)
                        self.assertEqual(symbol[5] & 0x80, 0x80)
                        obj = image
                    ref = self.linked('ld.lld', [obj], ['-shared'], reference=True)
                    candidate = self.linked('ld.lld', [obj], ['-shared'], output='dso')
                    self.assertEqual(Elf(candidate).symbols(True)['vfn'][5], Elf(ref).symbols(True)['vfn'][5])

    def test_f1215_gnu_bss_end_padding_and_explicit_script_control(self):
        for count in [0, 1, 5, 8, 9]:
            obj = self.obj('bss', f'.globl _start\n_start: ret\n.data\n.byte 1\n.quad _end\n.bss\n.skip {count}\n')
            for flavor in ['bald', 'ld.lld']:
                images = [Elf(self.linked(flavor, [obj], reference=ref, output=f'x{ref}')) for ref in [True, False]]
                self.assertEqual(images[0].sections.get('.bss', [0] * 6)[5], images[1].sections.get('.bss', [0] * 6)[5])
                if flavor == 'bald':
                    self.assertEqual(images[0].symbols()['_end'][0], images[1].symbols()['_end'][0])
                    self.assertEqual(images[0].symbols()['_end'][4], images[1].symbols()['_end'][4])
                    self.assertEqual(images[1].symbols()['_end'][0] % 8, 0)
            flags = self.script('SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } _end = .; }')
            explicit = Elf(self.linked('bald', [obj], flags))
            self.assertEqual(explicit.sections.get('.bss', [0] * 6)[5], count)

        alias = self.obj('alias-end', '.globl _start\n_start:ret\n.data\n.byte 1\n.quad _end\n')
        for reference in [True, False]:
            parsed = Elf(self.linked('bald', [alias], ['--defsym=end=_start'], reference))
            symbols = parsed.symbols()
            self.assertEqual(symbols['end'][0], symbols['_start'][0])
            self.assertEqual(symbols['end'][4], symbols['_start'][4])

    def test_f1216_lld_first_input_osabi_and_explicit_emulation(self):
        original = self.obj('abi', '.globl _start\n_start: ret\n')
        original_bytes = bytearray(original.read_bytes())
        original_bytes[7] = 0
        original.write_bytes(original_bytes)
        for abi in [3, 9, 12, 0]:
            path = self.root / f'abi{abi}.o'
            data = bytearray(original.read_bytes())
            data[7] = abi
            path.write_bytes(data)
            for objects, expected in [([path, original], abi), ([original, path], abi)]:
                # Avoid duplicate _start definitions without changing input order.
                for reference in [True, False]:
                    image = self.linked('ld.lld', objects, ['--allow-multiple-definition'], reference)
                    self.assertEqual(image.read_bytes()[7], expected)
            for reference in [True, False]:
                image = self.linked('ld.lld', [path], ['-m', 'elf_x86_64'], reference)
                self.assertEqual(image.read_bytes()[7], 0)

        # DSO-only and mixed input order use the same first nonzero ELF ABI.
        shared = self.linked('ld.lld', [original], ['-shared'], reference=True, output='provider.so')
        data = bytearray(shared.read_bytes())
        data[7] = 9
        shared.write_bytes(data)
        other = self.root / 'abi12.o'
        for objects, expected in [([shared], 9), ([shared, original], 9),
                                  ([other, shared], 12), ([shared, other], 9)]:
            for reference in [True, False]:
                image = self.linked('ld.lld', objects, ['-shared'], reference, output='mixed.so')
                self.assertEqual(image.read_bytes()[7], expected)

    def test_f1217_bare_arm_and_aarch64_layout(self):
        for target, machine, emulation, text, page in [
                ('arm-none-eabi', 'arm', 'armelf', 0x8000, 4096),
                ('armeb-none-eabi', 'arm', 'armelfb', 0x8000, 4096),
                ('aarch64-none-elf', 'aarch64', 'aarch64elf', 0x400000, 65536),
                ('aarch64_be-none-elf', 'aarch64', 'aarch64elfb', 0x400000, 65536)]:
            obj = self.obj('bare', '.globl _start\n_start: nop\n.data\n.word 1\n.bss\n.space 1\n', target=target)
            reference = self.root / 'reference'
            self.checked(['aarch64-linux-gnu-ld', '-m', emulation, *(['--be8'] if target.startswith('armeb') else []), obj, '-o', reference])
            image = self.linked('bald', [obj], ['-m', emulation, *(['--be8'] if target.startswith('armeb') else [])])
            actual, expected = Elf(image), Elf(reference)
            for name in ['.text', '.data', '.bss']:
                self.assertEqual(actual.sections[name][3], expected.sections[name][3], (target, name))
            self.assertEqual(actual.sections['.text'][3], text)
            self.assertTrue(all(p[7] == page for p in actual.segments if p[0] == 1))
            self.assertTrue(all(p[2] != 0 for p in actual.segments if p[0] == 1))
            self.assertEqual([p[7] for p in actual.segments if p[0] == 1],
                             [p[7] for p in expected.segments if p[0] == 1])
            # Bare ARM's effective common page also controls LOAD alignment;
            # ordinary Linux GNU defaults have a separate F571 policy.
            for page_option in ['common-page-size=0x20000', 'max-page-size=0x20000']:
                options = ['-m', emulation, *(['--be8'] if target.startswith('armeb') else []),
                           '-z', page_option]
                self.checked(['aarch64-linux-gnu-ld', *options, obj, '-o', reference])
                tuned = Elf(self.linked('bald', [obj], options))
                primary = Elf(reference)
                self.assertEqual([p[7] for p in tuned.segments if p[0] == 1],
                                 [p[7] for p in primary.segments if p[0] == 1])
                self.assertTrue(all(p[7] == 0x20000 for p in tuned.segments if p[0] == 1))
            alias = self.root / f'{target}-ld'
            if not alias.exists():
                alias.symlink_to(self.binary)
            output = self.root / 'inferred'
            self.checked([alias, '--no-fork', '--threads=1', *(['--be8'] if target.startswith('armeb') else []), obj, '-o', output])
            self.assertEqual(Elf(output).sections['.text'][3], text)

            insert = self.script('SECTIONS { .extra : { BYTE(0) } } INSERT AFTER .text;')
            extra_flags = ['-m', emulation, *(['--be8'] if target.startswith('armeb') else [])]
            self.checked(['aarch64-linux-gnu-ld', *extra_flags, *insert, obj, '-o', reference])
            inserted = Elf(self.linked('bald', [obj], [*extra_flags, *insert]))
            expected = Elf(reference)
            self.assertEqual(inserted.entry, expected.entry)
            self.assertEqual(inserted.sections['.text'][3], text)

            for mode in ['-shared', '-pie']:
                self.checked(['aarch64-linux-gnu-ld', *extra_flags, mode, obj, '-o', reference])
                dynamic = Elf(self.linked('bald', [obj], [*extra_flags, mode]))
                actual_load = next(p for p in dynamic.segments if p[0] == 1)
                expected_load = next(p for p in Elf(reference).segments if p[0] == 1)
                self.assertEqual(actual_load[2:4], expected_load[2:4], (target, mode))
                self.assertEqual(actual_load[2:4], (0, 0))
                self.assertEqual(actual_load[7], page)

    def test_f1223_gnu_partial_unwind_alignment_keeps_later_fdes(self):
        first = self.root / 'first.cc'
        first.write_text('template<int N> struct T{__attribute__((noinline)) static int f(){return N;}};\n'
                         'template<int N> int s(){return T<N>::f()+s<N-1>();}\n'
                         'template<> inline int s<0>(){return 0;}\nint a(){return s<3>();}\n')
        second = self.root / 'second.cc'
        second.write_text('int two(){throw 7;}\n')
        main = self.root / 'main.cc'
        main.write_text('extern int two(); int main(){try {two();} catch(int x){return x==7?0:1;}return 2;}\n')
        self.checked(['g++', '-O1', '-c', '-fno-pie', first, '-o', self.root / 'first.o'])
        self.checked(['g++', '-c', '-fno-pie', second, '-o', self.root / 'second.o'])
        stage = self.root / 'gnu.o'
        self.checked(['ld', '-r', self.root / 'first.o', '-o', stage])
        for reference in [True, False]:
            partial = self.linked('bald', [stage, self.root / 'second.o'], ['-r'], reference)
            frames = self.checked(['readelf', '-wf', partial])
            self.assertGreaterEqual(frames.count(b' FDE '), 2)
            self.assertNotIn(b'ZERO terminator', frames)
            executable = self.root / 'exception'
            self.checked(['g++', '-no-pie', main, partial, '-o', executable])
            self.checked([executable])

        # An explicitly terminated input may be fully aligned already. Its
        # terminator belongs inside the preceding record before concatenation.
        text = unwind_source(personality=False).replace('.balign 4\n.Lfde_end:', '.balign 8\n.Lfde_end:\n.long 0\n.long 0')
        terminated = self.obj('terminated', text)
        later = self.obj('later', '.globl later\nlater:\n.cfi_startproc\nret\n.cfi_endproc\n')
        for reference in [True, False]:
            partial = self.linked('bald', [terminated, later], ['-r'], reference)
            records = self.checked(['readelf', '-wf', partial])
            self.assertGreaterEqual(records.count(b' FDE '), 2)
            self.assertNotIn(b'ZERO terminator', records)

    def test_f1224_partial_gc_init_and_fini_defined_roots(self):
        obj = self.obj('gc', '.globl foo,bar\n.section .text.foo,"ax"\nfoo: ret\n.section .text.bar,"ax"\nbar: ret\n')
        for option in ['--init=bar', '--fini=bar']:
            for reference in [True, False]:
                image = self.linked('bald', [obj], ['-r', '--gc-sections', option], reference)
                sections = Elf(image).sections
                self.assertIn('.text.bar', sections)
                self.assertNotIn('.text.foo', sections)
            result, _ = self.link('bald', [obj], ['-r', '--gc-sections', '--init=absent'])
            self.assertNotEqual(result.returncode, 0)

    def test_f1226_lld_arm_raw_attributes_and_merged_requirements(self):
        for target in ['arm-none-eabi', 'armeb-none-eabi']:
            first = self.obj('v6', '.syntax unified\n.arch armv6\n.globl _start\n_start: bx lr\n', target)
            second = self.obj('v7', '.syntax unified\n.arch armv7-a\n.eabi_attribute 28, 1\n.globl later\nlater: bx lr\n', target)
            for objects in [[first, second], [second, first]]:
                expected = Elf(objects[0]).section_bytes(Elf(objects[0]).sections['.ARM.attributes'])
                for partial in [[], ['-r']]:
                    for reference in [True, False]:
                        image = self.linked('ld.lld', objects, [*partial, *(['--be8'] if target.startswith('armeb') else [])], reference)
                        parsed = Elf(image)
                        self.assertEqual(parsed.section_bytes(parsed.sections['.ARM.attributes']), expected)

    def test_f1227_lld_arm_unspecified_float_abi_defaults_soft(self):
        for target in ['arm-none-eabi', 'armeb-none-eabi']:
            obj = self.obj('float', '.globl _start\n_start: bx lr\n', target)
            for partial in [[], ['-r']]:
                for reference in [True, False]:
                    image = self.linked('ld.lld', [obj], [*partial, *(['--be8'] if target.startswith('armeb') else [])], reference)
                    self.assertEqual(elf(image)['flags'] & 0x600, 0x200)

    def test_f1231_gnu_partial_stack_flags_follow_inputs(self):
        for executable in [True, False]:
            obj = self.obj('stack', '.globl _start\n_start: ret\n.section .note.GNU-stack,"' + ('x' if executable else '') + '",@progbits\n')
            for option in ['execstack', 'noexecstack']:
                for reference in [True, False]:
                    image = self.linked('bald', [obj], ['-r', '-z', option], reference)
                    self.assertEqual(bool(Elf(image).sections['.note.GNU-stack'][2] & 4), executable)
            image = self.linked('bald', [obj], ['-z', 'noexecstack'])
            self.assertTrue(all(p[1] & 1 == 0 for p in Elf(image).segments if p[0] == 0x6474e551))

    def test_f1234_partial_retain_keeps_relocation_dependencies(self):
        obj = self.obj('retain', '.globl root,needed,extra,local_needed\nroot: .quad needed\nneeded: .quad local_needed\nextra: ret\nlocal_needed: .quad 1\nlocal_extra: .quad 2\n')
        self.checked(['objcopy', '--localize-symbol=local_needed', obj])
        names = self.root / 'keep.txt'
        names.write_text('root\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                image = self.linked(flavor, [obj], ['-r', '--retain-symbols-file=' + str(names)], reference)
                symbols = Elf(image).symbols()
                self.assertIn('root', symbols)
                self.assertIn('needed', symbols)
                self.assertIn('local_needed', symbols)
                self.assertNotIn('extra', symbols)
                self.assertNotIn('local_extra', symbols)
                self.checked(['ld', '-r', image, '-o', self.root / 'again.o'])

        for binding in ['.local', '.globl']:
            grouped = self.obj('grouped', '.globl root\nroot:ret\n.section .groupdata,"aG",@progbits,signature,comdat\n' + binding + ' signature\nsignature:.quad 42\n')
            for flavor in ['bald']:
                for reference in [True, False]:
                    image = self.linked(flavor, [grouped], ['-r', '--retain-symbols-file=' + str(names)], reference)
                    parsed = Elf(image)
                    self.assertIn('signature', parsed.symbols())
                    self.assertTrue(all(h[7] != 0 for h in parsed.headers if h[1] == 17))
                    self.checked(['ld', '-r', image, '-o', self.root / 'group-again.o'])

            image = self.linked('ld.lld', [grouped], ['-r', '--retain-symbols-file=' + str(names)])
            # LLD23 strips this signature and writes sh_info=0. Preserve the
            # required group identity in Bald, as GNU does, for downstream COMDAT.
            self.assertIn('signature', Elf(image).symbols())
            self.checked(['ld', '-r', image, '-o', self.root / 'lld-group-again.o'])

    def test_f1235_lld_partial_ignores_memory_regions(self):
        obj = self.obj('mem', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        flags = self.script('MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 1 ram (rw) : ORIGIN = 0x20000000, LENGTH = 1 } '
                            'SECTIONS { .text : { *(.text*) } > rom .data : { *(.data*) } > ram AT > rom }')
        for reference in [True, False]:
            image = self.linked('ld.lld', [obj], ['-r', *flags], reference)
            self.assertTrue(all(h[3] == 0 for h in Elf(image).headers))
        result, _ = self.link('ld.lld', [obj], flags)
        self.assertNotEqual(result.returncode, 0)
        # sh_addr is zeroed after raw script evaluation in LLD's -r path.
        # Ignoring MEMORY must not erase explicit addresses, dot history or
        # assignment-time ADDR/LOADADDR observations.
        for address, expected in [('', 0x1000), ('0x400000', 0x400000)]:
            flags = self.script('MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 1 '
                                'ram (rw) : ORIGIN = 0x20000000, LENGTH = 1 } '
                                'SECTIONS { . = 0x1000; prefix = ABSOLUTE(.); .text ' + address +
                                ' : { *(.text*) } >rom raw_end = ABSOLUTE(.); '
                                'raw_addr = ABSOLUTE(ADDR(.text)); raw_lma = ABSOLUTE(LOADADDR(.text)); '
                                '.data : { *(.data*) } >ram AT>rom }')
            reference = Elf(self.linked('ld.lld', [obj], ['-r', *flags], True, output='ref'))
            for attempt in range(2):
                image, route = self.compare('ld.lld', [obj], ['-r', *flags])
                if attempt:
                    self.assertIn('null-link:', route)
                output = Elf(image)
                self.assertTrue(all(h[3] == 0 for h in output.headers))
                for name, value in [('prefix', 0x1000), ('raw_end', expected + 1),
                                    ('raw_addr', expected), ('raw_lma', expected)]:
                    self.assertEqual(reference.symbols()[name][0], value)
                    self.assertEqual(output.symbols()[name], reference.symbols()[name])
            for ref in [True, False]:
                result, _ = self.link('ld.lld', [obj], flags, reference=ref, output='full')
                self.assertNotEqual(result.returncode, 0)

    def test_f1235_partial_memberships_preserve_logical_expressions(self):
        for mode in ['explicit','implicit','unknown','address']:
            member=(' > missing AT > absent' if mode=='unknown' else
                    ' > ram AT > rom' if mode in ['explicit','address'] else '')
            text=('MEMORY { rom (rx) : ORIGIN = 0x8000, LENGTH = 1 '
                  'ram (rw) : ORIGIN = 0x20000000, LENGTH = 1 } SECTIONS { . = 0x1000; .text '+
                  ('0x4000' if mode=='address' else '')+' : { *(.text) } '+
                  ('> rom' if mode in ['explicit','address'] else '')+
                  ' after_text = .; .data : { *(.data) } '+member+' after_data = .; } '
                  'origin = ORIGIN(rom); length = LENGTH(ram); text_address = ADDR(.text); '
                  'data_address = ADDR(.data); data_load = LOADADDR(.data);')
            images=self.compared('partial-memberships',text,[('.text',1,6,1),('.data',8,3,1)])
            expected={'after_text':1,'after_data':8,'origin':0x8000,'length':1,
                      'text_address':0,'data_address':0,'data_load':0x4001 if mode=='address' else 0x1001}
            for image in images:
                self.assertEqual(self.values(image,list(expected)),expected,mode)
                self.assertTrue(all(section[0][3]==0 for section in image['sections'].values()))

    def test_retained_partial_symbol_and_region_policies(self):
        obj = self.obj('retained', '.globl root,extra\nroot: ret\nextra: nop\nret\n.data\n.quad root\n')
        names = self.root / 'names.txt'
        names.write_text('root\n')
        for flavor in ['bald', 'ld.lld']:
            flags = ['-r', '--retain-symbols-file=' + str(names)]
            self.compare(flavor, [obj], flags)
            image, route = self.compare(flavor, [obj], flags)
            self.assertIn('null-link:', route)
            self.assertNotIn('extra', Elf(image).symbols())
            names.write_text('root\nextra\n')
            image, _ = self.compare(flavor, [obj], flags)
            self.assertIn('extra', Elf(image).symbols())
            names.write_text('root\n')
            image, _ = self.compare(flavor, [obj], flags)
            self.assertNotIn('extra', Elf(image).symbols())

    def test_f1237_gnu_nonalloc_discarded_local_is_diagnosed(self):
        first = self.obj('first', '.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: ret\n')
        for holder in ['.mymeta', '.debug_info', '.stab', '.gcc_except_table', '.line', '.gdb_index', '.gnu.linkonce.wi.test', '.gnu.debuglto_.debug_info']:
            second = self.obj('second', '.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: ret\nlocal: nop\n.section ' + holder + ',""\n.quad local\n')
            for partial in [[], ['-r']]:
                for reference in [True, False]:
                    result, _ = self.link('bald', [first, second], partial, reference=reference)
                    self.assertEqual(result.returncode == 0, holder != '.mymeta', result.stderr)
                ref, _ = self.link('ld.lld', [first, second], partial, reference=True)
                result, _ = self.link('ld.lld', [first, second], partial)
                self.assertEqual(result.returncode == 0, ref.returncode == 0, result.stderr)


    def obj_sections(self, name, sections):
        path=self.root/(name+'.o')
        elf_object(path,[{'name':n,'data':bytes(size) if kind!=8 else b'',
                          'size':size,'flags':flags,'type':kind,'align':1}
                         for n,size,flags,kind in sections])
        return path

    def compared(self, name, script, sections, *, partial=True, lld=True, flags=()):
        obj=self.obj_sections(name,sections);layout=self.root/(name+'.ld');layout.write_text(script)
        images=[]
        for reference in [True,False]:
            result,path=self.link('ld.lld' if lld else 'bald',[obj],
                                  [*(['-r'] if partial else []),'-T',layout,*flags],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            images.append(elf(path))
        return images

    def values(self,image,names):
        symbols=elf_symbols(image)
        return {name:symbols[name][0] for name in names}

    def test_nonallocated_owner_preserves_nominal_dot_in_partial_and_final_links(self):
        for partial in [False,True]:
            for address in ['', '0x880123']:
                text=('SECTIONS { .text 0x400000 : {*(.text)} '
                      '.query 0x401000 : {BYTE(1); . += 47;} .info '+address+
                      ' (INFO) : {inside = .; inside_abs = ABSOLUTE(.); BYTE(7); inside_end = .;} '
                      'after = .; alias = after; PROVIDE(provided = after); HIDDEN(hidden = after); absolute = ABSOLUTE(.); }')
                images=self.compared('owner',text,[('.text',12,6,1)],partial=partial,flags=['-u','provided'])
                names=['inside','inside_abs','inside_end','after','alias','provided','hidden','absolute']
                self.assertEqual(self.values(images[0],names),self.values(images[1],names))
                self.assertEqual(self.values(images[0],['after','absolute']),{'after':0x401030,'absolute':0x401030})
                self.assertEqual(images[1]['sections']['.text'][0][3],0 if partial else 0x400000)

    def test_preplacement_prefix_and_postbody_arithmetic_keep_their_phase(self):
        for initial in [0,0x1000]:
            text=(f'SECTIONS {{ . = {initial}; before = DEFINED(marker); marker = .; alias = marker; '
                  'PROVIDE(provided = marker); HIDDEN(hidden = marker); absolute = ABSOLUTE(.); '
                  'prefix_shifted = ABSOLUTE(.)-4; seen = DEFINED(marker); .text 0x400000 : {*(.text)} '
                  'later = marker; absolute_later = ABSOLUTE(marker); shifted = marker+4; '
                  'forced_shifted = ABSOLUTE(marker)-4; direct_shifted = ABSOLUTE(.)-4; }')
            images=self.compared('prefix',text,[('.text',4,6,1)],flags=['-u','provided'])
            names=['before','marker','alias','provided','hidden','absolute','prefix_shifted','seen',
                   'later','absolute_later','shifted','forced_shifted','direct_shifted']
            self.assertEqual(self.values(images[0],names),self.values(images[1],names))
            self.assertEqual(self.values(images[1],['direct_shifted']),{'direct_shifted':0})
            self.assertEqual(images[1]['sections']['.text'][0][3],0)

    def test_overlay_load_addresses_survive_zero_partial_wire_addresses(self):
        text=('SECTIONS { OVERLAY 0x500000 : AT(0x800000) { .one {*(.ov1)} .two {*(.ov2)} } } '
              'one_lma = LOADADDR(.one); two_lma = LOADADDR(.two); one_vma = ADDR(.one); two_vma = ADDR(.two);')
        for lld,partial in [(False,False),(False,True),(True,True)]:
            images=self.compared('overlay',text,[('.ov1',3,2,1),('.ov2',2,2,1)],lld=lld,partial=partial)
            names=['one_lma','two_lma','one_vma','two_vma']
            self.assertEqual(self.values(images[0],names),self.values(images[1],names))
            for name in ['.one','.two']:
                self.assertEqual(images[0]['sections'][name][0][3],images[1]['sections'][name][0][3])

if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
