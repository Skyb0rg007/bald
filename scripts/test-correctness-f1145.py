#!/usr/bin/env python3
"""F1145 GNU GOTPCREL/PC16 unwind support, LLD refusal, and runtime regressions."""
from pathlib import Path
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from correctness_f1145 import source, flags, linked, inspect, relocations
from correctness_unwind import frames, check_header

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class UnwindPointers(Audit):
    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def test_extended_writer_restarts_after_normal_fdes_without_duplicate_rows(self):
        for encoding, personality in [(0x1b, True), (0x12, False), (0x1a, False)]:
            ordinary_source = source(personality=False).replace('probe', 'ordinary')
            ordinary = self.obj('ordinary', ordinary_source)
            extended = self.obj('extended', source(encoding, personality=personality))
            options = flags(self, 'exec', encoding == 0x12)
            for reference in self.arms():
                path = linked(self, [ordinary, extended], options, reference)
                _, _, fdes = frames(path)
                self.assertEqual(len(fdes), 2)
                inspect(self, path, personality=False, function='ordinary')
                inspect(self, path, personality=personality, encoding=encoding)
            if not REFERENCE_ONLY:
                for changed in [False, True, True]:
                    if changed:
                        self.obj('ordinary', ordinary_source.replace('ret\n.Lend:', 'nop;nop;ret\n.Lend:'))
                    path, _ = self.compare('bald', [ordinary, extended], options)
                    _, record = inspect(self, path, personality=False, function='ordinary')
                    self.assertEqual(record['extent'], 3 if changed else 1)
                    inspect(self, path, personality=personality, encoding=encoding)
                    self.assertEqual(len(frames(path)[2]), 2)

    def test_personality_got_slot_bindings_and_addends(self):
        for binding in ['local', 'hidden', 'global']:
            for addend in [-8, 0, 8]:
                obj = self.obj('personality', source(binding=binding, addend=addend))
                for mode in ['exec', 'pie', 'shared']:
                    for reference in self.arms():
                        path = linked(self, [obj], flags(self, mode), reference)
                        inspect(self, path, binding=binding, mode=mode, addend=addend)
        obj = self.obj('weak', source(binding='weak-undefined', define=False))
        for mode in ['exec', 'pie', 'shared']:
            for reference in self.arms():
                path = linked(self, [obj], flags(self, mode), reference)
                inspect(self, path, binding='weak-undefined', mode=mode)

        if not REFERENCE_ONLY:
            obj = self.obj('unapplied', source())
            path = linked(self, [obj], [*flags(self, 'shared'), '--no-apply-dynamic-relocs'])
            elf, _ = inspect(self, path, mode='shared')
            self.assertEqual(elf.section_bytes(elf.sections['.got']), bytes(8))

    def test_pc16_fde_pointers_and_header_lookup(self):
        for encoding in [0x12, 0x1a]:
            obj = self.obj('short', source(encoding, personality=False))
            for mode in ['exec', 'pie', 'shared']:
                for reference in self.arms():
                    path = linked(self, [obj], flags(self, mode, encoding == 0x12), reference)
                    inspect(self, path, personality=False, encoding=encoding)

        # GNU decodes an unsigned negative field modulo 2^16 for both its
        # FDE and header table; retain this observable default-layout behavior.
        obj = self.obj('unsigned-default', source(0x12, personality=False))
        for reference in self.arms():
            path = linked(self, [obj], flags(self, 'exec'), reference)
            elf, _, fdes = frames(path)
            self.assertEqual(fdes[0]['pc'], elf.symbols()['probe'][0] + 65536)
            check_header(elf, fdes)

    def test_pc16_and_gotpcrel_overflows_are_refused(self):
        short = self.obj('short-far', source(0x12, personality=False))
        got = self.obj('got-far', source())
        for obj, placement, kind in [(short, ['-Ttext=0x400000', '--section-start=.eh_frame=0x420000'], 'PC16'),
                                     (short, ['-Ttext=0x440000', '--section-start=.eh_frame=0x420000'], 'PC16'),
                                     (got, ['-Ttext=0x400000', '--section-start=.eh_frame=0x401000', '--section-start=.eh_frame_hdr=0x402000', '--section-start=.got=0x900000000'], 'GOTPCREL')]:
            for reference in self.arms():
                result, _ = self.link('bald', [obj], ['--eh-frame-hdr', '-e', 'probe', *placement], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                diagnostic = result.stderr.decode()
                self.assertIn(kind, diagnostic)
                self.assertRegex(diagnostic, 'truncated|out of range|overflow|fit')

        for encoding in [0x12, 0x1a]:
            obj = self.obj('wide-short', source(encoding, personality=False))
            for delta in [-65536, -32768, 32768, 65532]:
                options = ['--eh-frame-hdr', '-e', 'probe', '-Ttext='+hex(0x500000+32+delta),
                           '--section-start=.eh_frame=0x500000', '--section-start=.eh_frame_hdr=0x600000']
                for reference in self.arms():
                    path = linked(self, [obj], options, reference)
                    elf, _, fdes = frames(path)
                    field = fdes[0]['address'] + 8
                    self.assertEqual(elf.symbols()['probe'][0]-field, delta)
                    self.assertEqual(int.from_bytes(elf.bytes_at(field, 2), 'little'), delta & 0xffff)
                    if encoding == 0x12 and delta >= 0 or encoding == 0x1a and -32768 <= delta <= 32767:
                        check_header(elf, fdes)

    def test_lld_pc16_support_range_binding_and_gotpcrel_refusal(self):
        got = self.obj('unsupported-got', source())
        for reference in self.arms():
            result, _ = self.link('ld.lld', [got], ['--eh-frame-hdr', '-e', 'probe'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            diagnostic = result.stderr.decode()
            self.assertTrue('GOTPCREL' in diagnostic or '(9)' in diagnostic, diagnostic)
        for encoding in [0x12, 0x1a]:
            for binding in ['local', 'hidden', 'global']:
                assembly = source(encoding, personality=False)
                if binding != 'local':assembly = assembly.replace('.short .Lbegin-.', '.short probe-.')
                if binding == 'hidden':assembly = assembly.replace('.globl probe', '.globl probe\n.hidden probe')
                obj = self.obj('lld-short', assembly)
                for mode in ['exec', 'pie', 'shared']:
                    for reference in self.arms():
                        result, path = self.link('ld.lld', [obj], flags(self, mode, encoding == 0x12), reference=reference)
                        if binding == 'global' and mode == 'shared':
                            self.assertNotEqual(result.returncode, 0)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr.decode())
                            inspect(self, path, personality=False, encoding=encoding)
            obj = self.obj('lld-short-range', source(encoding, personality=False))
            for delta, valid in [(-32772, False), (-32768, True), (32764, True), (32768, False), (65532, False)]:
                options = ['--eh-frame-hdr', '-e', 'probe', '-Ttext='+hex(0x500000+32+delta),
                           '--section-start=.eh_frame=0x500000', '--section-start=.eh_frame_hdr=0x600000']
                for reference in self.arms():
                    result, path = self.link('ld.lld', [obj], options, reference=reference)
                    self.assertEqual(result.returncode == 0, valid, result.stderr.decode())
                    if valid:
                        elf, _, fdes = frames(path)
                        pc = elf.symbols()['probe'][0]
                        # LLD builds this table from S+A even when unsigned
                        # decoding of a negative PC16 field wraps by 64 KiB.
                        self.assertEqual(fdes[0]['pc'], pc + (65536 if encoding == 0x12 and delta < 0 else 0))
                        check_header(elf, [dict(record, pc=pc) for record in fdes])

    def test_global_comdat_pc_resolves_winner_before_personality_pruning(self):
        for personality in [False, True, 'weak']:
            start = '.section .text.start,"ax"\n.globl _start\n_start:call probe\n'
            if personality is True:
                start += 'call personality\n'
            start += 'mov $60,%eax;xor %edi,%edi;syscall\n'
            winner = start + '.section .text.probe,"axG",@progbits,probe,comdat\n.globl probe\n.type probe,@function\nprobe:ret\n'
            if personality is True:
                winner += '.text\n.globl personality\n.type personality,@function\npersonality:ret\n'
            winner += '.section .note.GNU-stack,"",@progbits\n'
            first = self.obj('global-winner', winner)
            assembly = source(personality=bool(personality), define=False,
                              binding='weak-undefined' if personality == 'weak' else 'global')
            assembly = assembly.replace('.section .text.probe,"ax",@progbits',
                                        '.section .text.probe,"axG",@progbits,probe,comdat')
            assembly = assembly.replace('.long .Lbegin-.', '.long probe-.')
            second = self.obj('global-loser', assembly)
            for pie in [False, True]:
                options = ['--gc-sections', '--eh-frame-hdr', '-e', '_start']
                if pie:options += ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2']
                for reference in self.arms():
                    path = linked(self, [first, second], options, reference)
                    elf, cies, fdes = frames(path)
                    self.assertEqual(len(fdes), 1)
                    self.assertEqual(fdes[0]['pc'], elf.symbols()['probe'][0])
                    self.assertEqual(elf.sections['.eh_frame_hdr'][5], 8)
                    if personality:
                        got = elf.sections['.got'];self.assertEqual(got[5], 8)
                        self.assertEqual(cies[fdes[0]['cie']]['personality'][1], got[3])
                        expected = elf.symbols()['personality'][0] if personality is True else 0
                        self.assertEqual(int.from_bytes(elf.bytes_at(got[3], 8), 'little'), expected)
                    self.assertEqual(self.tool([path]).returncode, 0)

    def test_live_global_comdat_undefined_personality_is_not_suppressed(self):
        live = self.obj('global-live', '.text\n.globl _start\n_start:call probe;mov $60,%eax;xor %edi,%edi;syscall\n.section .text.probe,"axG",@progbits,probe,comdat\n.globl probe\nprobe:ret\n.section .note.GNU-stack,"",@progbits\n')
        loser = self.obj('global-live-loser', source(define=False).replace(
            '.section .text.probe,"ax",@progbits', '.section .text.probe,"axG",@progbits,probe,comdat').replace('.long .Lbegin-.', '.long probe-.'))
        for pie in [False, True]:
            options = ['--gc-sections', '--eh-frame-hdr', '-e', '_start']
            if pie:options += ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2']
            for reference in self.arms():
                result, _ = self.link('bald', [live, loser], options, reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('personality', result.stderr.decode())
                self.assertNotIn('no GOT entry', result.stderr.decode())


    def test_neutral_pc_without_collection_retains_personality_diagnostic(self):
        start = self.obj('neutral-start', '.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n')
        for binding in ['.globl missing', '.weak missing']:
            assembly = source(define=False).replace('.long .Lbegin-.',
                '.long 0\n.reloc .-4,R_X86_64_NONE,missing') + '\n' + binding + '\n'
            obj = self.obj('neutral-frame', assembly)
            for reference in self.arms():
                result, _ = self.link('bald', [start, obj], ['--eh-frame-hdr', '-e', '_start'], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('personality', result.stderr.decode())

    def test_scripted_merge_scan_order_preserves_got_and_runtime(self):
        script = self.root / 'merge-order.ld'
        script.write_text('ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text.start) *(.text.personality) } .merged : { KEEP(*(.text.merged)) } .eh_frame_hdr : { *(.eh_frame_hdr) } .eh_frame : { KEEP(*(.eh_frame)) } .got : { *(.got) } .got.plt : { *(.got.plt) } .data : { *(.data*) } .bss : { *(.bss*) } }')
        start = self.obj('merge-entry', '.section .text.start,"ax"\n.globl _start\n_start:call probe;call personality;mov $60,%eax;xor %edi,%edi;syscall\n.section .note.GNU-stack,"",@progbits\n')
        for merge in [False, True]:
            declaration = '.section .text.merged,"axM",@progbits,1' if merge else '.section .text.merged,"ax",@progbits'
            assembly = source().replace('.section .text.probe,"ax",@progbits', declaration).replace('.long .Lbegin-.', '.long probe-.')
            frame = self.obj('merge-frame', assembly)
            duplicate = self.obj('merge-duplicate', declaration+'\n.byte 0xc3\n.section .note.GNU-stack,"",@progbits\n')
            for threads in [1, 8]:
                options = ['--gc-sections', '--eh-frame-hdr', '-T', str(script), '--threads='+str(threads)]
                for reference in self.arms():
                    # GNU does not implement the worker flag.
                    flags = options[:-1] if reference else options
                    path = linked(self, [start, frame, duplicate], flags, reference)
                    elf, cies, fdes = frames(path)
                    self.assertEqual(elf.sections['.merged'][5], 1 if merge else 2)
                    self.assertEqual(len(fdes), 1)
                    self.assertEqual(fdes[0]['pc'], elf.symbols()['probe'][0])
                    got = elf.sections['.got'];self.assertEqual(got[5], 8)
                    self.assertEqual(cies[fdes[0]['cie']]['personality'][1], got[3])
                    self.assertEqual(int.from_bytes(elf.bytes_at(got[3], 8), 'little'), elf.symbols()['personality'][0])
                    self.assertEqual(self.tool([path]).returncode, 0)

    def test_sframe_scan_order_keeps_local_hidden_and_preemptible_rules(self):
        if not shutil.which('as'):self.skipTest('GNU assembler unavailable')
        for binding in ['local-relocation', 'hidden', 'preemptible']:
            assembly = '.text\n.globl exported\n.type exported,@function\n'
            if binding == 'hidden':assembly += '.hidden exported\n'
            assembly += 'exported:\n.cfi_startproc\nmov $7,%eax;ret\n.cfi_endproc\n.size exported,.-exported\n'
            entry = 'exported'
            if binding == 'hidden':
                assembly += '.globl entry\n.type entry,@function\nentry:jmp exported\n';entry = 'entry'
            assembly += '.section .note.GNU-stack,"",@progbits\n'
            path = self.root / 'sframe.s';path.write_text(assembly);obj = self.root / 'sframe.o'
            result = self.tool(['as', '--gsframe', path, '-o', obj])
            if result.returncode:self.skipTest('assembler lacks --gsframe')
            if binding != 'local-relocation':
                elf = Elf(obj);data = bytearray(elf.data);table = elf.sections['.symtab']
                strings = elf.section_bytes(elf.headers[table[6]])
                index = next(i for i, at in enumerate(range(table[4], table[4]+table[5], 24))
                             if elf.string(strings, struct.unpack_from('<I', data, at)[0]) == 'exported')
                relocation = elf.sections['.rela.sframe'][4]
                info = struct.unpack_from('<Q', data, relocation+8)[0]
                struct.pack_into('<Q', data, relocation+8, (index << 32) | (info & 0xffffffff))
                obj.write_bytes(data)
            for threads in [1, 8]:
                for reference in self.arms():
                    options = ['-shared', '--eh-frame-hdr']
                    if not reference:options += ['--threads='+str(threads)]
                    result, image = self.link('bald', [obj], options, reference=reference)
                    if binding == 'preemptible':
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('PC32', result.stderr.decode())
                        continue
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    elf = Elf(image);section = elf.sections['.sframe'];data = elf.section_bytes(section)
                    start = 28 + data[7] + struct.unpack_from('<I', data, 20)[0]
                    address = section[3] + struct.unpack_from('<i', data, start)[0]
                    self.assertEqual(address, elf.symbols()['exported'][0])
                    self.checked([sys.executable, '-c', 'import ctypes,sys;assert getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2])()==7', image, entry])

    def test_dead_fde_does_not_demand_undefined_personality(self):
        dead = self.obj('dead', source(define=False))
        live = self.obj('live', '.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n')
        for reference in self.arms():
            path = linked(self, [live, dead], ['--gc-sections', '--eh-frame-hdr'], reference)
            self.assertEqual(self.tool([path]).returncode, 0)
            elf = Elf(path)
            self.assertNotIn('probe', elf.symbols())
            self.assertFalse(relocations(elf))
            self.assertFalse(elf.sections.get('.eh_frame', (0, 0, 0, 0, 0, 0))[5])
            if '.got' in elf.sections:
                self.assertFalse(any(elf.section_bytes(elf.sections['.got'])))

        # A live FDE using that same personality must still diagnose it.
        for reference in self.arms():
            result, _ = self.link('bald', [dead], ['--gc-sections', '--eh-frame-hdr', '-e', 'probe'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('personality', result.stderr.decode())
        mixed = source(define=False).replace('.L', '.Ldead').replace('probe', 'dead_probe')
        mixed += source(personality=False).replace('.L', '.Llive').replace('probe', 'live_probe')
        obj = self.obj('mixed-cies', mixed)
        entry = self.obj('mixed-main', '.globl _start\n_start:call live_probe;mov $60,%eax;xor %edi,%edi;syscall\n')
        for reference in self.arms():
            # GNU retains this undefined-symbol check when another FDE in
            # the same input EH section is live, even with distinct CIEs.
            result, _ = self.link('bald', [entry, obj], ['--gc-sections', '--eh-frame-hdr'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('personality', result.stderr.decode())

    def test_emit_relocs_preserves_supported_unwind_relocation_types(self):
        for encoding, personality, kind in [(0x1b, True, 9), (0x12, False, 13)]:
            obj = self.obj('relocs', source(encoding, personality=personality))
            for reference in self.arms():
                path = linked(self, [obj], [*flags(self, 'exec', encoding == 0x12), '--emit-relocs'], reference)
                elf, _ = inspect(self, path, personality=personality, encoding=encoding)
                self.assertTrue(any(entry[1] == kind for entry in relocations(elf, '.rela.eh_frame')))

    @unittest.skipIf(REFERENCE_ONLY, 'Bald malformed-input safety controls')
    def test_malformed_unwind_relocation_indices_and_fields_are_rejected(self):
        for encoding, personality, kind, width in [(0x1b, True, 9, 4), (0x12, False, 13, 2)]:
            obj = self.obj('malformed', source(encoding, personality=personality))
            elf = Elf(obj)
            table = elf.sections['.rela.eh_frame']
            location = next(at for at in range(table[4], table[4]+table[5], 24)
                            if struct.unpack_from('<Q', elf.data, at+8)[0] & 0xffffffff == kind)
            original = obj.read_bytes()
            offset = struct.unpack_from('<Q', original, location)[0]
            eh = elf.sections['.eh_frame']
            record = 0
            while True:
                end = record + 4 + struct.unpack_from('<I', original, eh[4]+record)[0]
                if record <= offset < end:break
                record = end
            for failure in ['symbol', 'field']:
                data = bytearray(original)
                if failure == 'symbol':
                    struct.pack_into('<Q', data, location+8, (0xfffffff0 << 32) | kind)
                else:
                    struct.pack_into('<Q', data, location, end-width+1)
                obj.write_bytes(data)
                result, _ = self.link('bald', [obj], flags(self, 'exec', encoding == 0x12))
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                self.assertIn('symbol' if failure == 'symbol' else 'eh_frame', result.stderr.decode())
                self.assertNotIn('panicked', result.stderr.decode())
            obj.write_bytes(original)

    @unittest.skipIf(REFERENCE_ONLY, 'retained routes are Bald-specific')
    def test_retained_fresh_and_null_outputs_match(self):
        for encoding, personality in [(0x1b, True), (0x12, False), (0x1a, False)]:
            obj = self.obj('retained', source(encoding, personality=personality))
            options = flags(self, 'exec', encoding == 0x12)
            for _ in range(2):
                path, _ = self.compare('bald', [obj], options)
                _, record = inspect(self, path, personality=personality, encoding=encoding)
                self.assertEqual(record['extent'], 1)
            original = source(encoding, personality=personality)
            changed = original.replace('.Lbegin:\nret\n.Lend:', '.Lbegin:\nnop;nop;ret\n.Lend:')
            self.assertNotEqual(changed, original)
            obj = self.obj('retained', changed)
            path, _ = self.compare('bald', [obj], options)
            _, record = inspect(self, path, personality=personality, encoding=encoding)
            self.assertEqual(record['extent'], 3)
            path, route = self.compare('bald', [obj], options)
            _, record = inspect(self, path, personality=personality, encoding=encoding)
            self.assertEqual(record['extent'], 3)
            self.assertIn('bald: null-link:', route)

    def test_cpp_exception_unwinds_through_got_and_pc16_frames(self):
        helper = self.root / 'helper.cc'
        helper.write_text('''#include <unwind.h>
#include <stdint.h>
extern "C" _Unwind_Reason_Code __gxx_personality_v0(int,_Unwind_Action,uint64_t,_Unwind_Exception*,_Unwind_Context*);
static int count;
extern "C" int personality_calls(){return count;}
extern "C" _Unwind_Reason_Code personality(int v,_Unwind_Action a,uint64_t c,_Unwind_Exception*e,_Unwind_Context*x){++count;return __gxx_personality_v0(v,a,c,e,x);}
extern "C" void raise_it(){throw 42;}
''')
        main = self.root / 'main.cc'
        main.write_text('extern "C" void through(); extern "C" int personality_calls(); int main(){try{through();}catch(int x){return x==42&&personality_calls()>0?0:1;}return 2;}\n')
        for name in ['helper', 'main']:
            self.checked(['g++', '-c', '-fPIC', '-O1', '-fno-omit-frame-pointer', self.root / (name + '.cc'), '-o', self.root / (name + '.o')])
        refs = self.root / 'refs';refs.mkdir();(refs / 'ld').symlink_to(shutil.which('ld'))
        (self.root / 'ld').symlink_to(self.binary)
        for encoding in [0x1b, 0x1a, 0x12]:
            obj = self.obj('through', source(encoding, define=False, runtime=True))
            for mode in ['exec', 'pie', 'shared']:
                for reference in self.arms():
                    directory = refs if reference else self.root
                    output = self.root / 'runtime-image'
                    objects = [self.root / 'helper.o', obj]
                    if mode != 'shared':objects += [self.root / 'main.o']
                    options = ['-no-pie' if mode == 'exec' else '-pie' if mode == 'pie' else '-shared', '-Wl,--eh-frame-hdr']
                    if encoding == 0x12:
                        options += ['-Wl,-Ttext=0x414000,--section-start=.eh_frame=0x410000,--section-start=.eh_frame_hdr=0x420000']
                    if not reference:options += ['-Wl,--no-fork,--threads=1']
                    self.checked(['g++', '-B' + str(directory) + '/', *options, *objects, '-o', output])
                    # Other compiler FDEs use standard encodings; locate the new frame independently.
                    elf = Elf(output)
                    _, cies, fdes = frames(output);check_header(elf, fdes)
                    record = next(row for row in fdes if row['pc'] == elf.symbols()['through'][0])
                    self.assertEqual(cies[record['cie']]['function_encoding'], encoding)
                    if mode == 'shared':
                        library = self.root / 'libthrough.so';output.rename(library)
                        output = self.root / 'runtime-main'
                        self.checked(['g++', self.root / 'main.o', library, '-Wl,-rpath,' + str(self.root), '-o', output])
                    run = self.tool([output]);self.assertEqual(run.returncode, 0, run.stderr.decode())


if __name__ == '__main__':
    unittest.main()
