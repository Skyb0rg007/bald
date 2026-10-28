#!/usr/bin/env python3
"""F613/F615-F619: segment, TLS and load-region reference contracts."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Layout(Audit):
    def input(self, tls=False, align=1):
        source = '.globl _start\n.text\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n.data\n.balign ' + str(align) + '\n.quad 7\n.bss\n.space 8\n.section .rodata,"a"\n.quad 9\n.section .foo,"aw"\n.quad 11\n'
        if tls:
            source += '.section .tdata,"awT",@progbits\n.globl tls\n.type tls,@tls_object\ntls:.byte 5\n.section .tbss,"awT",@nobits\n.balign 4\n.space 16\n'
        return self.obj('input', source)

    def script(self, source):
        path = self.root / 'script.ld'
        path.write_text(source)
        return path

    def image(self, obj, flags, flavor, reference=False, success=True):
        result, output = self.link(flavor, [obj], flags, reference=reference)
        self.assertEqual(result.returncode == 0, success, (flavor, reference, result.stderr))
        self.assertNotIn(b'panicked at', result.stderr)
        return output, result

    def symbols(self, output):
        return {row[0].decode(): int(row[2], 16) for row in
                (line.split() for line in self.checked(['nm', '-P', output]).splitlines())
                if len(row) >= 3 and row[1] != b'U'}

    @staticmethod
    def tls(image):
        return [(p[3], p[5], p[6], p[7]) for p in image['programs'] if p[0] == 7]

    def test_F613_separate_code_survives_moved_noncode_sections(self):
        obj = self.input()
        for move in ['-Tdata=0x300000', '-Tdata=0x600000', '-Tbss=0x100000', '--section-start=.foo=0x300000',
                     '--section-start=.rodata=0x100000', '-Trodata-segment=0x600000', '-Trodata-segment=0x100000']:
            facts = []
            for reference in [True, False]:
                output, _ = self.image(obj, ['-z', 'separate-code', move], 'bald', reference)
                image = elf(output)
                text = image['sections']['.text'][0]
                self.assertEqual(text[3] % 4096, 0, (move, reference))
                loads = [p for p in image['programs'] if p[0] == 1 and p[3] <= text[3] < p[3] + p[6]]
                self.assertEqual(len(loads), 1)
                self.assertEqual(loads[0][1], 5)
                self.assertGreater(loads[0][2], 0)
                self.assertEqual(self.tool([output]).returncode, 0)
                facts.append(text[3])
            self.assertEqual(*facts)

    def test_F615_tls_symbols_need_a_tls_segment_when_observed(self):
        script = self.script('PHDRS { t PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); } SECTIONS { . = 0x400000; .text : { *(.text) } :t . = ALIGN(0x1000); .tdata : { *(.tdata) } :d }')
        for referenced in [False, True]:
            source = '.globl _start\n.text\n_start:' + ('mov %fs:x@tpoff,%rax\n' if referenced else '') + 'mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .tdata,"awT",@progbits\n.globl x\n.type x,@tls_object\nx:.quad 5\n'
            obj = self.obj('tls-' + str(referenced), source)
            for stripped in [False, True]:
                for flavor in ['bald', 'ld.lld']:
                    valid = flavor == 'bald' or stripped
                    for reference in [True, False]:
                        output, result = self.image(obj, ['-T', script, *(['-s'] if stripped else [])], flavor, reference, valid)
                        if not valid:
                            self.assertIn(b'PT_TLS', result.stderr)
                        else:
                            self.assertFalse(self.tls(elf(output)))

        for kind in ['local', 'absolute', 'export']:
            source = '.globl _start\n.text\n_start:ret\n.section .tdata,"awT",@progbits\n'
            source += ('.globl x\n' if kind != 'local' else '') + '.type x,@tls_object\n'
            source += 'x = 9\n' if kind == 'absolute' else 'x:.quad 5\n'
            obj = self.obj('observed-' + kind, source)
            flags = ['-T', script, *(['-shared', '-s'] if kind == 'export' else [])]
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    self.image(obj, flags, flavor, reference, flavor == 'bald' or kind == 'absolute')

    def test_F616_explicit_and_lld_tls_spans_allow_intervening_data(self):
        obj = self.input(tls=True)
        for explicit in [False, True]:
            script = self.script(('PHDRS { t PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); tls PT_TLS FLAGS(4); } ' if explicit else '') +
                'SECTIONS { . = 0x400000; .text : { *(.text) } ' + (':t ' if explicit else '') +
                '. = ALIGN(0x1000); .tdata : { *(.tdata) } ' + (':d :tls ' if explicit else '') +
                '.data : { *(.data) } ' + (':d ' if explicit else '') +
                '.tbss : { *(.tbss) } ' + (':d :tls ' if explicit else '') +
                '.bss : { *(.bss) } ' + (':d ' if explicit else '') + '/DISCARD/ : { *(.foo .rodata) } }')
            for flavor in ['bald', 'ld.lld']:
                facts = []
                for reference in [True, False]:
                    output, _ = self.image(obj, ['-T', script], flavor, reference, explicit or flavor == 'ld.lld')
                    if explicit or flavor == 'ld.lld':
                        facts.append(self.tls(elf(output)))
                if facts:
                    self.assertEqual(*facts)

    def test_F616_tls_gap_does_not_include_a_later_overlapping_data_section(self):
        obj = self.input(tls=True)
        for data_address in ['', '0x401008']:
            script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .tdata : { *(.tdata) } . = ALIGN(16); .tbss : { *(.tbss) } .data ' + data_address + ' : { *(.data) } .bss : { *(.bss) } /DISCARD/ : { *(.foo .rodata) } }')
            for flavor in ['bald', 'ld.lld']:
                facts = []
                for reference in [True, False]:
                    output, _ = self.image(obj, ['-T', script], flavor, reference)
                    image = elf(output)
                    facts.append((self.tls(image), image['sections']['.data'][0][3]))
                self.assertEqual(*facts)

    def test_F617_empty_symbol_sections_do_not_spend_the_load_region(self):
        obj = self.input()
        for declared_headers in [False, True]:
            for load_region in ['rom', 'ram']:
                for inherit in [False, True]:
                    prefix = 'PHDRS { t PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); } ' if declared_headers else ''
                    text_phdr, data_phdr = (':t', ':d') if declared_headers else ('', '')
                    script = self.script(prefix + 'MEMORY { rom (rx) : ORIGIN = 0x100000, LENGTH = 0x10000 ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } >rom ' + text_phdr + ' .e : { marker = .; } >ram AT>' + load_region + ' ' + data_phdr + ' .data : { *(.data) } >ram ' + ('' if inherit else 'AT>' + load_region) + ' ' + data_phdr + ' /DISCARD/ : { *(.foo .rodata .bss) } } data_lma = LOADADDR(.data);')
                    for flavor in ['bald', 'ld.lld']:
                        facts = []
                        for reference in [True, False]:
                            output, _ = self.image(obj, ['-T', script], flavor, reference)
                            names = self.symbols(output)
                            facts.append(tuple(names[n] for n in ['marker', 'data_lma']))
                        self.assertEqual(*facts, (declared_headers, load_region, inherit, flavor))

    def test_F618_load_region_alignment_uses_lld_final_section_alignment(self):
        obj = self.input(align=64)
        for declared in ['', ' ALIGN(16)', ' ALIGN(128)']:
            script = self.script('MEMORY { rom (rx) : ORIGIN = 0x100000, LENGTH = 0x10000 ram (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 } SECTIONS { .text : { BYTE(0) } >rom .data :' + declared + ' { *(.data) } >ram AT>rom /DISCARD/ : { *(.foo .rodata .bss .text) } } data_lma = LOADADDR(.data);')
            for flavor in ['bald', 'ld.lld']:
                facts = []
                for reference in [True, False]:
                    output, _ = self.image(obj, ['-T', script], flavor, reference)
                    facts.append(self.symbols(output)['data_lma'])
                self.assertEqual(*facts)

    def test_F619_header_loads_validate_virtual_and_physical_header_space(self):
        obj = self.input()
        for address, load in [(0, None), (0x40, None), (0x400000, None), (0x400000, 0), (0x400000, 0x40), (0x400000, 0x600000)]:
            script = self.script('PHDRS { t PT_LOAD FILEHDR PHDRS FLAGS(5); d PT_LOAD FLAGS(6); } SECTIONS { . = ' + str(address) + '; .text : ' + ('' if load is None else 'AT(' + str(load) + ') ') + '{ *(.text) } :t . = ALIGN(0x1000); .data : { *(.data) } :d /DISCARD/ : { *(.foo .rodata .bss) } }')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    output, result = self.image(obj, ['-T', script], flavor, reference, (address >= 4096 and (flavor == 'ld.lld' or load is None or load >= 4096)))
                    if address < 4096 or (flavor != 'ld.lld' and load is not None and load < 4096):
                        self.assertIn(b'headers', result.stderr.lower())
                    else:
                        self.assertTrue(all(p[5] <= p[6] for p in elf(output)['programs'] if p[0] == 1))
                        self.assertEqual(self.tool([output]).returncode, 0)


if __name__ == '__main__':
    Layout.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
