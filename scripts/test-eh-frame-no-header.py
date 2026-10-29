#!/usr/bin/env python3
"""No-header frame rebuilding keeps validation, parallel output and retained slots."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_unwind import frames

Audit.binary = Path(sys.argv.pop(1)).resolve()


class NoHeader(Audit):
    def source(self, bits, padding=1, count=2):
        syscall = 'mov $1,%eax\nxor %ebx,%ebx\nint $0x80' if bits == 32 else 'mov $60,%eax\nxor %edi,%edi\nsyscall'
        text = '.text\n.globl _start\n_start:\n.cfi_startproc\n' + syscall
        text += f'\n.rept {padding}\nnop\n.endr\n.cfi_endproc\n'
        for index in range(count - 1):
            text += (f'.globl f{index}\nf{index}:\n.cfi_startproc\n'
                     f'.rept {padding}\nnop\n.endr\nret\n.cfi_endproc\n')
        return text + '.section .note.GNU-stack,"",@progbits\n'

    def inspect(self, path, expected):
        image, _, records = frames(path)
        self.assertNotIn('.eh_frame_hdr', image.sections)
        self.assertEqual(len(records), expected)
        symbols = image.symbols()
        self.assertEqual({row['pc'] for row in records},
                         {symbols['_start'][0], *[symbols[f'f{i}'][0] for i in range(expected - 1)]})
        self.assertTrue(all(row['extent'] > 0 for row in records))
        self.assertEqual(self.tool([path]).returncode, 0)
        return [(row['pc'], row['extent']) for row in records]

    def test_retained_frames_and_slots_survive_input_edits_and_header_toggle(self):
        for bits in [32, 64]:
            machine = ['-m', 'elf_i386'] if bits == 32 else []
            for flavor in ['bald', 'ld.lld']:
                for padding in [1, 7, 1]:
                    obj = self.obj('frames', self.source(bits, padding),
                                   'i386-linux-gnu' if bits == 32 else 'x86_64-linux-gnu')
                    flags = [*machine, '-e', '_start', '--no-eh-frame-hdr']
                    image, _ = self.compare(flavor, [obj], flags)
                    observed = self.inspect(image, 2)
                    # The second same-input link also exercises retained/null replay.
                    image, _ = self.compare(flavor, [obj], flags)
                    self.assertEqual(self.inspect(image, 2), observed)
                    result, reference = self.link(flavor, [obj], flags, reference=True, output='reference')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual([extent for _, extent in self.inspect(reference, 2)],
                                     [extent for _, extent in observed])
                    enabled, _ = self.compare(flavor, [obj], [*machine, '-e', '_start', '--eh-frame-hdr'])
                    self.assertIn('.eh_frame_hdr', frames(enabled)[0].sections)
                    disabled, _ = self.compare(flavor, [obj], flags)
                    self.assertEqual(self.inspect(disabled, 2), observed)

    def test_parallel_runs_preserve_every_record_without_header(self):
        obj = self.obj('parallel', self.source(64, 1, 5000))
        for flavor in ['bald', 'ld.lld']:
            flags = ['-e', '_start', '--no-eh-frame-hdr', '--threads=4']
            image, _ = self.compare(flavor, [obj], flags)
            self.inspect(image, 5000)

    def test_no_header_still_rejects_bad_pc_encoding_and_relocation_overflow(self):
        # A well-formed CIE carrying an unsupported FDE pointer form reaches
        # the actual relocated-field decoder, even when no table is emitted.
        malformed = self.obj('bad-encoding', '''.text
.globl _start
_start: ret
.section .eh_frame,"a",@progbits
.Lcie: .long .Lcie_end-.Lcie-4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 16
.uleb128 1
.byte 0x1e
.byte 0x0c,7,8,0x90,1
.balign 8
.Lcie_end:
.Lfde: .long .Lfde_end-.Lfde-4
.long .-.Lcie
.long _start-.
.long 1
.uleb128 0
.balign 8
.Lfde_end:
''')
        ordinary = self.obj('far-frame', self.source(64))
        script = self.root / 'far.ld'
        script.write_text('SECTIONS { .text 0x90000000 : { *(.text) } .eh_frame 0x400000 : { *(.eh_frame) } }')
        for flavor in ['bald', 'ld.lld']:
            for header in ['--eh-frame-hdr', '--no-eh-frame-hdr']:
                result, _ = self.link(flavor, [malformed], [header, '-e', '_start'])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'unsupported pc_begin encoding', result.stderr)
                result, _ = self.link(flavor, [ordinary], [header, '-e', '_start', '-T', script])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'out of range', result.stderr)
                reference, _ = self.link(flavor, [ordinary], [header, '-e', '_start', '-T', script], reference=True)
                self.assertNotEqual(reference.returncode, 0)


if __name__ == '__main__':
    unittest.main()
