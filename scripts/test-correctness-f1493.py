#!/usr/bin/env python3
"""PIC narrow script constants, with GNU/LLD reference and refusal controls."""
from pathlib import Path
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-f1493-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = dict(os.environ, BALD_CACHE='0')
        for name in ['ld', 'ld.lld']:
            (self.root / name).symlink_to(BINARY)

    def tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                              capture_output=True, timeout=90)

    def object(self, arch, source):
        (self.root / 'a.s').write_text(source)
        result = self.tool(['clang', '--target=' + arch + '-linux-gnu', '-c', 'a.s', '-o', 'a.o'])
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def links(self, arch, lld, flags, source, script, success=True, expected=None):
        self.object(arch, source)
        (self.root / 's.ld').write_text(script)
        reference = reference_lld('ld.lld') if lld else shutil.which(arch + '-linux-gnu-ld')
        if reference is None:
            self.skipTest('GNU cross linker unavailable: ' + arch)
        for linker in [reference, self.root / ('ld.lld' if lld else 'ld')]:
            result = self.tool([linker, *flags, '-T', 's.ld', 'a.o', '-o', 'out'])
            self.assertEqual(result.returncode == 0, success,
                             f'{arch} {lld} {flags} {linker}: {result.stderr.decode()}')
            if success and expected is not None:
                image = Elf(self.root / 'out')
                if expected == 'kernel':
                    symbols = image.symbols()
                    delta = symbols['_end'][0] - symbols['_start'][0]
                    expected_bytes = struct.pack('<II', delta & 0xffffffff, delta >> 32)
                else:
                    expected_bytes = expected
                self.assertEqual(image.section_bytes(image.sections['.data'])[:len(expected_bytes)], expected_bytes)
                for name in ['.rela.dyn', '.rel.dyn']:
                    self.assertFalse(image.sections.get(name, (0,)*10)[5], name)

    def test_constants_and_kernel_image_header(self):
        source = '.text\n.globl _start\n_start: nop\n.data\n.long sz_lo\n.long sz_hi\n'
        for arch in ['aarch64', 'riscv64']:
            for lld in [False, True]:
                for mode in [['-pie'], ['-shared', '-Bsymbolic'], *([['-shared']] if not lld else [])]:
                    for expression in ['0x1234', '(_end - _start)']:
                        # Force a known text size even with RISC-V compressed instructions.
                        text = source.replace('_start: nop', '_start: .long 0')
                        script = f'SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .data : {{ *(.data) }} _end = .; sz_lo = ({expression}) & 0xffffffff; sz_hi = ({expression}) >> 32; }}'
                        self.links(arch, lld, mode, text, script,
                                   expected='kernel' if expression.startswith('(') else struct.pack('<II', 0x1234, 0))

    def test_moving_and_preemptible_values_still_rejected(self):
        for arch in ['aarch64', 'riscv64']:
            source = '.text\n.globl _start\n_start: .long 0\n.data\n.long sz_lo\n'
            for lld in [False, True]:
                self.links(arch, lld, ['-shared', '-Bsymbolic'], source,
                           'SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } sz_lo = _start; }', success=False)
            self.links(arch, True, ['-shared'], source,
                       'SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } sz_lo = 0x1234; }', success=False)

    def test_x86_gnu_refusal_is_unchanged(self):
        self.links('x86_64', False, ['-shared', '-Bsymbolic'],
                   '.text\n.globl _start\n_start: ret\n.data\n.long sz_lo\n',
                   'SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } sz_lo = 0x1234; }', success=False)

    def test_dead_fields_do_not_trigger_late_refusal(self):
        for arch in ['aarch64', 'riscv64']:
            self.links(arch, False, ['-pie', '--gc-sections'],
                       '.text\n.globl _start\n_start: .long 0\n.section .dead,"a"\n.long sz_lo\n',
                       'ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text) } .dead : { *(.dead) } sz_lo = _start; }')

if __name__ == '__main__':
    unittest.main()
