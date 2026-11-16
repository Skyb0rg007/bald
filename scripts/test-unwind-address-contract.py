#!/usr/bin/env python3
"""Short unwind pointers and their search index must name the actual function."""
from pathlib import Path
import ctypes
import platform
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class UnwindAddresses(Audit):
    def object(self, encoding):
        return self.obj('unwind', '''.text
.globl victim
.protected victim
.type victim,@function
victim:ret
.size victim,.-victim
.section .eh_frame,"a",@progbits
cie:
.long cie_end-cie_body
cie_body:
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.uleb128 16
.uleb128 1
.byte ENCODING
.byte 0x0c,7,8,0x90,1
.balign 4
cie_end:
fde:
.long fde_end-fde_body
fde_body:
.long .-cie
.short victim-.
.short 1
.uleb128 0
.balign 4
fde_end:
.section .note.GNU-stack,"",@progbits
'''.replace('ENCODING', str(encoding)))

    def flags(self, personality, text):
        script = self.root / 'layout.ld'
        script.write_text('SECTIONS { .eh_frame 0x40000 : { *(.eh_frame) } '
                          '.eh_frame_hdr : { *(.eh_frame_hdr) } '
                          f'.text {text:#x} : SUBALIGN(1) {{ *(.text) }} }}\n')
        return [f'--personality={personality}', '--eh-frame-hdr', '-T', script, '-e', 'victim']

    def test_short_pointer_signedness_and_reach_in_full_and_cached_links(self):
        for encoding, limits in [(0x1a, (-0x8000, 0x7fff)), (0x12, (0, 0xffff))]:
            obj = self.object(encoding)
            low, high = limits
            for personality in ['gnu', 'lld']:
                deltas = [-0x8000, 0x4000, 0x7fff, -0x8001, 0x8000] if encoding == 0x1a else [0x4000, 0x8000, 0xffff, -0x4000, 0x10000]
                for delta in deltas:
                    with self.subTest(encoding=encoding, personality=personality, delta=delta):
                        # This fixture's initial-location field is at .eh_frame+0x20.
                        flags = self.flags(personality, 0x40020 + delta)
                        valid = low <= delta <= high
                        image, message = self.compare('bald', [obj], flags, success=valid)
                        if not valid:
                            self.assertIn('out of range', message)
                        if valid:
                            elf = Elf(image)
                            frame = elf.section_bytes(elf.sections['.eh_frame'])
                            fde = 4 + struct.unpack_from('<I', frame)[0]
                            field = elf.sections['.eh_frame'][3] + fde + 8
                            value = struct.unpack_from('<h' if encoding == 0x1a else '<H', frame, fde+8)[0]
                            actual = elf.symbols()['victim'][0]
                            self.assertEqual(actual - field, delta)
                            self.assertEqual(field + value, actual)
                            header = elf.sections['.eh_frame_hdr']
                            data = elf.section_bytes(header)
                            self.assertEqual(header[3] + struct.unpack_from('<i', data, 12)[0], actual)

    @unittest.skipUnless(sys.platform.startswith('linux') and platform.machine() == 'x86_64',
                         'native x86-64 Linux unwinder required')
    def test_native_unwinder_finds_a_representable_frame(self):
        try:
            find = ctypes.CDLL('libgcc_s.so.1')._Unwind_Find_FDE
        except (OSError, AttributeError):
            self.skipTest('libgcc unwinder unavailable')

        class Bases(ctypes.Structure):
            _fields_ = [('text', ctypes.c_void_p), ('data', ctypes.c_void_p), ('function', ctypes.c_void_p)]

        find.argtypes = [ctypes.c_void_p, ctypes.POINTER(Bases)]
        find.restype = ctypes.c_void_p
        obj = self.object(0x1a)
        for personality in ['gnu', 'lld']:
            flags = [*self.flags(personality, 0x44000), '-shared']
            result, image = self.link('bald', [obj], flags, output=personality + '.so')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            library = ctypes.CDLL(str(image))
            address = ctypes.cast(library.victim, ctypes.c_void_p).value
            bases = Bases()
            self.assertTrue(find(address, ctypes.byref(bases)))
            self.assertEqual(bases.function, address)
            self.compare('bald', [obj], [*self.flags(personality, 0x4c000), '-shared'], success=False)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
