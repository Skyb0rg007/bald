#!/usr/bin/env python3
"""Resolved FDE liveness, neutralized partial inputs and stable header tables."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols
from correctness_unwind import frames, check_header


def cie(word=8, encoding=0x1b):
    return ('.section .eh_frame,"a",@progbits\n.Lcie:\n.long .Lcie_end-.Lcie_body\n'
            '.Lcie_body: .long 0\n.byte 1\n.asciz "zR"\n.uleb128 1\n'
            f'.sleb128 -{word}\n.byte {16 if word == 8 else 8}\n.uleb128 1\n.byte {encoding}\n'
            f'.byte 0x0c,{7 if word == 8 else 4},{word},0x90,1\n.balign {word}\n.Lcie_end:\n')


def fde(name, target, word=4):
    return (f'.L{name}: .long .L{name}_end-.L{name}_body\n.L{name}_body: .long .-.Lcie\n'
            f'{".quad" if word == 8 else ".long"} {target}\n'
            f'{".quad" if word == 8 else ".long"} 1\n.uleb128 0\n.balign 8\n.L{name}_end:\n')


class Unwind(Audit):
    def header(self, path):
        parsed = elf(path)
        row, data = parsed['sections']['.eh_frame_hdr']
        self.assertEqual(data[0], 1)
        return row, data

    def test_f522_gnu_pic_rewrites_same_width_absolute_fde_encoding(self):
        for word in [4, 8]:
            target = 'i386-linux-gnu' if word == 4 else 'x86_64-linux-gnu'
            for binding in ['local', 'global', 'hidden']:
                prefix = '.globl code\n' if binding != 'local' else ''
                if binding == 'hidden': prefix += '.hidden code\n'
                obj = self.obj('absolute', prefix + '.text\n.globl _start\n_start:\ncode: ret\n' + cie(word, 0) +
                               fde('code', 'code', word), target)
                for mode in ['executable', 'pie', 'shared']:
                    flags = [*(['-m', 'elf_i386'] if word == 4 else []), '-e', '_start', '--eh-frame-hdr', *(['-pie'] if mode == 'pie' else ['-shared'] if mode == 'shared' else [])]
                    for flavor in ['bald', 'ld.lld']:
                        for reference in [True, False]:
                            result, path = self.link(flavor, [obj], flags, reference=reference)
                            expected = mode == 'executable' or flavor == 'bald'
                            self.assertEqual(result.returncode == 0, expected,
                                             (word, binding, mode, flavor, reference, result.stderr))
                            if not expected: continue
                            parsed, cies, records = frames(path)
                            self.assertEqual(len(records), 1)
                            encoding = cies[records[0]['cie']]['function_encoding']
                            self.assertEqual(encoding, 0 if mode == 'executable' else 0x1b if word == 4 else 0x1c)
                            self.assertEqual(records[0]['pc'], parsed.symbols()['code'][0], (word,binding,mode,flavor,reference,parsed.symbols()))
                            self.assertEqual(records[0]['extent'], 1)
                            check_header(parsed, records)
                            dynamic = elf(path)['sections']
                            for name in ['.rel.dyn', '.rela.dyn']:
                                if name in dynamic:
                                    row, data = dynamic[name]
                                    fmt = '<II' if word == 4 else '<QQq'
                                    for relocation in struct.iter_unpack(fmt, data):
                                        self.assertEqual(relocation[1] & (0xff if word == 4 else 0xffffffff), 0,
                                                         (word,binding,mode,flavor,reference,relocation))

    def test_f522_native_exception_unwinds_through_converted_frame(self):
        source = self.root / 'throw.cpp'
        source.write_text('extern "C" void bridge(); extern "C" void bomb() { throw 7; }\n'
                          'int main() { try { bridge(); } catch(int n) { return n == 7 ? 0 : 2; } return 1; }\n')
        self.checked(['g++', '-fPIE', '-c', source, '-o', self.root / 'throw.o'])
        bridge = self.obj('bridge', '.text\n.globl bridge\n.type bridge,@function\nbridge:\n'
                          'push %rbp\nmov %rsp,%rbp\ncall bomb\npop %rbp\nret\n.Lbridge_end:\n' + cie(8, 0) +
                          '.long .Lfde_end-.Lfde_body\n.Lfde_body: .long .-.Lcie\n'
                          '.quad bridge\n.quad .Lbridge_end-bridge\n.uleb128 0\n'
                          '.byte 0x41,0x0e,16,0x86,2,0x43,0x0d,6\n.balign 8\n.Lfde_end:\n'
                          '.section .note.GNU-stack,"",@progbits\n')
        (self.root / 'ld.bfd').symlink_to(self.binary)
        for reference in [True, False]:
            image = self.root / 'throw'
            flags = [] if reference else ['-B' + str(self.root) + '/', '-Wl,--no-fork,--threads=1']
            self.checked(['g++', '-fuse-ld=bfd', '-pie', *flags, self.root / 'throw.o', bridge,
                          '-Wl,--eh-frame-hdr', '-o', image])
            self.assertEqual(self.tool([image]).returncode, 0)
            parsed, cies, records = frames(image)
            address = parsed.symbols()['bridge'][0]
            frame = next(record for record in records if record['pc'] == address)
            self.assertEqual(cies[frame['cie']]['function_encoding'], 0x1c)
            check_header(parsed, records)

    def test_f522_parallel_rebuild_preserves_rewritten_cie_ownership(self):
        count = 66000
        obj = self.obj('large', '.text\n.globl _start\n_start:\n' +
                       ''.join(f'f{i}: ret\n' for i in range(count)) + cie(8, 0) +
                       ''.join(fde(str(i), f'f{i}', 8) for i in range(count)))
        expected = None
        for reference, threads in [(True, 1), (False, 1), (False, 4)]:
            result, path = self.link('bald', [obj], ['-pie', '--eh-frame-hdr',
                                     *([] if reference else [f'--threads={threads}'])], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed, cies, records = frames(path)
            self.assertEqual(len(records), count)
            self.assertEqual(len(cies), 1)
            self.assertEqual(next(iter(cies.values()))['function_encoding'], 0x1c)
            check_header(parsed, records)
            if not reference:
                contents = parsed.section_bytes(parsed.sections['.eh_frame'])
                if expected is None: expected = contents
                else: self.assertEqual(contents, expected)

    def test_f528_resolves_global_targets_and_distinguishes_absolute_and_raw(self):
        code = self.obj('code', '.section .text.foo,"ax"\n.globl foo\nfoo: ret\n')
        for form in ['global', 'absolute', 'raw']:
            obj = self.obj('frames', '.globl _start\n_start: ret\n' + cie() +
                           fde('start', '_start-.') + fde('other',
                           'foo-.' if form == 'global' else 'absy-.' if form == 'absolute' else '0x1234') +
                           ('.globl absy\n.set absy,0x500000\n' if form == 'absolute' else ''))
            for flavor in ['ld.lld', 'bald']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj, code], ['--gc-sections', '--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode, 0, (form, flavor, reference, result.stderr))
                    parsed, cies, records = frames(path)
                    if flavor == 'ld.lld':
                        self.assertEqual(len(records), 1, (form, reference, records))
                        check_header(parsed, records)
                    else:
                        self.assertEqual(len(records), 1 if form == 'absolute' else 2, (form, reference, records))
                        row, data = self.header(path)
                        if form == 'global':
                            self.assertIn('foo', parsed.symbols())
                        if form == 'absolute':
                            check_header(parsed, records)
                        else:
                            self.assertEqual(data[:4], b'\x01\x1b\xff\xff')
                            self.assertEqual(row[5], 8)

    def test_f528_nonzero_relocation_against_null_is_dead(self):
        for target, instructions in [('riscv64-linux-gnu', 'ret'), ('loongarch64-linux-gnu', 'ret')]:
            provider = self.obj('provider', '.section .text.foo,"axG",@progbits,foo,comdat\n'
                                '.globl foo\n.type foo,@function\nfoo: .cfi_startproc\n'
                                + instructions + '\n.cfi_endproc\n', target)
            duplicate = self.root / 'duplicate.o'
            duplicate.write_bytes(provider.read_bytes())
            result, partial = self.link('ld.lld', [provider, duplicate], ['-r'], output='partial.o', reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            start = self.obj('start', '.text\n.globl _start\n_start: .cfi_startproc\n'
                             'bl foo\nret\n.cfi_endproc\n' if target.startswith('loong') else
                             '.text\n.globl _start\n_start: .cfi_startproc\ncall foo\nret\n.cfi_endproc\n', target)
            for flavor in ['ld.lld', 'bald']:
                for reference in [False, True] if flavor == 'ld.lld' else [False]:
                    result, path = self.link(flavor, [partial, start], ['--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode, 0, (target, flavor, reference, result.stderr))
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 2, (target, flavor, records))
                    check_header(parsed, records)

    def test_f528_comdat_global_pc_uses_winning_definition(self):
        first = self.obj('winner', '.text\n.globl _start\n_start: lea foo(%rip),%rax\nret\n'
                         '.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: ret\n' +
                         cie() + fde('start', '_start-.') + fde('foo', 'foo-.'))
        second = self.obj('loser', '.section .text.foo,"axG",@progbits,foo,comdat\n'
                          '.globl foo\nfoo: nop\nret\n' + cie() + fde('foo', 'foo-.'))
        for reference in [True, False]:
            result, path = self.link('ld.lld', [first, second], ['--gc-sections', '--eh-frame-hdr'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            parsed, _, records = frames(path)
            self.assertEqual(len(records), 3)
            self.assertEqual(sum(record['pc'] == parsed.symbols()['foo'][0] for record in records), 2)
            unique = list({record['pc']: record for record in reversed(records)}.values())
            check_header(parsed, unique)

    def test_f529_exact_first_still_checks_later_gnu_omit(self):
        for reason in ['zero', 'global']:
            first = fde('first', 'global_code-.' if reason == 'global' else 'code-.')
            if reason == 'zero':
                first = first.replace('.long 1\n.uleb128 0', '.long 0\n.uleb128 0')
            obj = self.obj('later-omit', '.globl _start,global_code\n_start:\n'
                           'global_code:\ncode: ret\n' + cie() + first + fde('raw', '0x1234'))
            for reference in [True, False]:
                result, path = self.link('bald', [obj], ['--eh-frame-hdr'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                row, header = self.header(path)
                self.assertEqual(len(header), 8)
                self.assertEqual(header[2:4], b'\xff\xff')
                self.assertIn(b'no .eh_frame_hdr table', result.stderr)

    def test_f529_combines_independent_input_proofs_before_deduplication(self):
        for alias in [False, True]:
            inputs = []
            for index in range(3):
                prefix = '.globl _start\n_start:\n' if index == 0 else ''
                # Each object has its own CIE/relocations and a local section PC.
                # The first object's end label aliases the second input's start.
                target = 'code+4-.' if alias and index == 0 else 'code-.'
                inputs.append(self.obj(f'part{index}', '.section .text.parts,"ax",@progbits\n' + prefix + 'code: .fill 4,1,0x90\n'
                                       + cie() + fde('frame', target)))
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, path = self.link(flavor, inputs, ['--eh-frame-hdr'], reference=reference)
                    if alias and flavor == 'bald':
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                        self.assertIn(b'overlapping FDEs', result.stderr)
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr)
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 3)
                    distinct = list({record['pc']: record for record in reversed(records)}.values())
                    check_header(parsed, distinct)
                    _, header = self.header(path)
                    self.assertEqual(struct.unpack_from('<I', header, 8)[0], 2 if alias else 3)

    def test_f529_zero_ranges_preserve_personality_and_first_live_table_row(self):
        for ranges in [[0], [0, 1], [1, 0], [0, 0], [1, 1]]:
            obj = self.obj('zero', '.globl _start\n_start: ret\n' + cie() +
                           ''.join(fde(str(i), '_start-.').replace('.long 1\n', f'.long {extent}\n')
                                   for i, extent in enumerate(ranges)))
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], ['--eh-frame-hdr'], reference=reference)
                    success = flavor == 'ld.lld' or sum(bool(n) for n in ranges) < 2
                    self.assertEqual(result.returncode == 0, success, (ranges,flavor,reference,result.stderr))
                    if not success:
                        self.assertIn(b'overlapping FDEs', result.stderr)
                        continue
                    parsed, _, records = frames(path)
                    row, data = self.header(path)
                    if flavor == 'bald' and not any(ranges):
                        self.assertEqual(row[5], 12)
                        self.assertEqual(data[:4], b'\x01\x1b\xff\xff')
                    else:
                        candidates = records if flavor == 'ld.lld' else [record for record in records if record['extent']]
                        check_header(parsed, candidates[:1])
                        self.assertEqual(row[5], 20)

    def test_f529_default_and_gnu_unique_end_aliases_need_no_address_option(self):
        for unique in [False, True]:
            section = '.text.a' if unique else '.init'
            other = '.text.b' if unique else '.text'
            obj = self.obj('unconfigured', f'.section {section},"ax"\na: .fill 16,1,0x90\nend_a:\n'
                           f'.section {other},"ax"\n.globl _start\n_start:\nb: nop\n' +
                           cie() + fde('a', 'end_a-.') + fde('b', 'b-.'))
            flags = ['--unique=.text.*'] if unique else []
            for reference in [True, False]:
                result, path = self.link('bald', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, (unique,reference,result.stderr))
                symbols = elf_symbols(elf(path))
                self.assertEqual(symbols['end_a'][0], symbols['b'][0], (unique,reference,symbols))
                result, _ = self.link('bald', [obj], [*flags,'--eh-frame-hdr'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'overlapping FDEs', result.stderr)

    def test_f529_script_alignment_can_create_or_break_aliases(self):
        for length in [3, 4]:
            obj = self.obj('align', f'.section .text.a,"ax"\na: .fill {length},1,0x90\nend_a:\n'
                           '.section .text.b,"ax"\n.globl _start\n_start:\nb: nop\n' +
                           cie() + fde('a', 'end_a-.') + fde('b', 'b-.'))
            script = self.root / 'align.ld'
            size = 20 if length == 3 else 28
            script.write_text('SECTIONS { .t 0x10001 : {*(.text.a) . = ALIGN(4); *(.text.b)} '
                              '.eh_frame 0x20000 : {*(.eh_frame)} .eh_frame_hdr : {*(.eh_frame_hdr)} '
                              '.after : { QUAD(SIZEOF(.eh_frame_hdr)); } } ASSERT(SIZEOF(.eh_frame_hdr) == '+str(size)+', "final count");')
            for flavor in ['bald', 'ld.lld']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], ['-T',script,'--eh-frame-hdr'], reference=reference)
                    success = length == 4 or flavor == 'ld.lld'
                    self.assertEqual(result.returncode == 0, success, (length,flavor,reference,result.stderr))
                    if not success:
                        self.assertIn(b'overlapping FDEs',result.stderr)
                        continue
                    parsed, _, records = frames(path)
                    self.assertEqual([record['pc'] for record in records], [0x10001+length, 0x10004 if length == 3 else 0x10008])
                    check_header(parsed, records[:1] if length == 3 else records)
                    data = elf(path)
                    self.assertEqual(data['sections']['.eh_frame_hdr'][0][5], size)
                    self.assertEqual(struct.unpack('<Q',data['sections']['.after'][1])[0],size)

    def test_f529_final_addresses_reflow_header_and_following_symbols(self):
        for boundary, wide in [(False, False), (True, False), (False, True), (True, True)]:
            obj = self.obj('alias', '.section .text.a,"ax"\n.globl _start\n_start:\na: nop\n'
                           '.section .text.b,"ax"\nb: nop\n' + cie() +
                           fde('a', 'a+1-.' if boundary else 'a-.') + fde('b', 'b-.'))
            script = self.root / 'alias.ld'
            address = 0x100000000 if wide else 0x30000
            size = 32 if wide else 20
            script.write_text('SECTIONS { .a 0x10000 : {*(.text.a)} .b '+
                              ('0x10001' if boundary else '0x10000') +
                              ' : {*(.text.b)} .eh_frame 0x20000 : {*(.eh_frame)} .eh_frame_hdr '+hex(address)+
                              ' : {*(.eh_frame_hdr)} .after : { after_start = .; QUAD(SIZEOF(.eh_frame_hdr)); QUAD(ADDR(.after)); } }'+
                              ' ASSERT(SIZEOF(.eh_frame_hdr) == '+str(size)+', "final table count");')
            flags = ['-T', script, '--eh-frame-hdr', *([] if boundary else ['--no-check-sections'])]
            for flavor in ['ld.lld', 'bald']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'ld.lld', (boundary,wide,flavor,reference,result.stderr))
                    if flavor == 'bald':
                        self.assertIn(b'overlapping FDEs', result.stderr)
                        continue
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 2)
                    self.assertEqual(records[0]['pc'], records[1]['pc'])
                    check_header(parsed, records[:1])
                    data = elf(path)
                    self.assertEqual(data['sections']['.eh_frame_hdr'][0][5], size)
                    after = data['sections']['.after']
                    self.assertEqual(after[0][3], address + size)
                    self.assertEqual(struct.unpack('<QQ', after[1]), (size, address + size))
                    self.assertEqual(elf_symbols(data)['after_start'][0], address + size)

    def test_f529_cross_relocations_and_zero_ranges_use_actual_written_fields(self):
        for target, instruction, word in [('riscv64-linux-gnu', 'nop', 8), ('loongarch64-linux-gnu', 'nop', 8),
                                           ('i386-linux-gnu', 'nop', 4)]:
            for empty in [False, True]:
                obj = self.obj('cross', '.section .text.a,"ax"\n.globl _start\n_start: .cfi_startproc\n'+instruction+'\n.cfi_endproc\n'
                               '.section .text.b,"ax"\nb: .cfi_startproc\n'+('' if empty else instruction+'\n')+'.cfi_endproc\n', target)
                script = self.root / 'cross.ld'
                script.write_text('SECTIONS { .a 0x10000 : {*(.text.a)} .b 0x10000 : {*(.text.b)} .eh_frame 0x20000 : {*(.eh_frame)} .eh_frame_hdr : {*(.eh_frame_hdr)} }')
                for reference in [True, False]:
                    result, path = self.link('ld.lld', [obj], ['-T', script, '--no-check-sections', '--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode, 0, (target,empty,reference,result.stderr))
                    parsed, _, records = frames(path)
                    live = [record for record in records if record['extent']]
                    self.assertGreaterEqual(len(live), 1)
                    check_header(parsed, live[:1])
                    self.assertEqual(elf(path)['sections']['.eh_frame_hdr'][0][5], 20)

    def test_f529_generated_plt_overlap_errors_only_when_enabled(self):
        provider = self.obj('provider', '.globl external\n.type external,@function\nexternal: ret\n')
        self.checked(['ld', '-shared', provider, '-o', self.root / 'libprovider.so'])
        main = self.obj('plt-main', '.globl _start\n_start: .cfi_startproc\ncall external@PLT\nret\n.cfi_endproc\n')
        script = self.root / 'plt-alias.ld'
        script.write_text('SECTIONS { .text 0x10000 : {*(.text)} .plt 0x10000 : {*(.plt)} .eh_frame 0x20000 : {*(.eh_frame)} .eh_frame_hdr : {*(.eh_frame_hdr)} }')
        for enabled in [False, True]:
            for reference in [True, False]:
                result, path = self.link('bald', [main, self.root/'libprovider.so'],
                                         ['-T',script,'--no-check-sections','--eh-frame-hdr', *([] if enabled else ['--no-ld-generated-unwind-info'])], reference=reference)
                self.assertEqual(result.returncode == 0, not enabled, (enabled,reference,result.stderr))
                if enabled: self.assertIn(b'overlapping FDEs', result.stderr)
                else:
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 1)
                    check_header(parsed, records)

    def test_f529_duplicate_starts_keep_first_only_in_lld_header(self):
        for order in ['sorted', 'reversed']:
            obj = self.obj('duplicate', '.globl _start\n_start: ret\n.globl f\nf: ret\n' + cie() +
                           (fde('start', '_start-.') if order == 'sorted' else '') +
                           fde('one', 'f-.') + fde('two', 'f-.') +
                           (fde('start', '_start-.') if order != 'sorted' else ''))
            for flavor in ['ld.lld', 'bald']:
                for reference in [True, False]:
                    result, path = self.link(flavor, [obj], ['--eh-frame-hdr'], reference=reference)
                    self.assertEqual(result.returncode == 0, flavor == 'ld.lld', (flavor, reference, result.stderr))
                    if flavor == 'bald':
                        self.assertIn(b'overlapping FDEs', result.stderr)
                        continue
                    parsed, _, records = frames(path)
                    self.assertEqual(len(records), 3)
                    row, data = self.header(path)
                    self.assertEqual(struct.unpack_from('<I', data, 8)[0], 2)
                    self.assertEqual(row[5], 28)
                    unique = list({record['pc']: record for record in reversed(records)}.values())
                    check_header(parsed, unique)
                    f = parsed.symbols()['f'][0]
                    first = next(record for record in records if record['pc'] == f)
                    entries = [struct.unpack_from('<ii', data, at) for at in range(12, len(data), 8)]
                    self.assertEqual(next(fde + row[3] for pc, fde in entries if pc + row[3] == f), first['address'])
            # No search table is requested: retain both original FDE programs.
            for flavor in ['ld.lld', 'bald']:
                result, path = self.link(flavor, [obj])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(frames(path)[2]), 3)


if __name__ == '__main__':
    Unwind.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
