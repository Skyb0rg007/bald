#!/usr/bin/env python3
"""Import naming, GNU DLL flag, and discarded PC-relative debug fields."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_pe_image import Pe
Audit.binary = Path(sys.argv.pop(1)).resolve()

class Backlog(Audit):
    def test_discarded_riscv_uleb(self):
        obj = self.obj('rv', '.section .text.live,"ax"\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ndead: ret\nend:\n.section .debug_info,"",@progbits\n.byte 2\n.reloc 0, R_RISCV_SET_ULEB128, end\n.reloc 0, R_RISCV_SUB_ULEB128, dead\n', target='riscv64-linux-gnu')
        for flavor, expected in [('bald', b'\x02'), ('ld.lld', b'\x00')]:
            result, path = self.link(flavor, [obj], ['-m', 'elf64lriscv', '--gc-sections', '-e', '_start'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(elf(path)['sections']['.debug_info'][1], expected)

    def test_gdb_index_configured_legacy_ranges(self):
        obj = self.obj('ranges', '.section .text.dead,"ax"\ndead: ret\ndeadend:\n.section .text.live,"ax"\n.globl _start\n_start: ret\nliveend:\n.section .debug_abbrev,"",@progbits\n.byte 1,17,0,0x55,0x17,0,0,0\n.section .debug_info,"",@progbits\n.long infoend-header\nheader: .short 4\n.long 0\n.byte 8,1\n.long 0\ninfoend:\n.section .debug_ranges,"",@progbits\n.quad dead,deadend,_start,liveend,0,0\n')
        expected = None
        for rule in [None, '.debug_ranges=0xffffffffffffffff', '.debug_*=0xffffffffffffffff', '*=0x1000']:
            flags = ['--gc-sections', '--gdb-index', '-e', '_start']
            if rule: flags += ['-z', 'dead-reloc-in-nonalloc=' + rule]
            result, path = self.link('ld.lld', [obj], flags)
            self.assertEqual(result.returncode, 0, result.stderr)
            index = elf(path)['sections']['.gdb_index'][1]
            header = struct.unpack_from('<6I', index)
            addresses = index[header[3]:header[4]]
            self.assertTrue(addresses)
            if expected is None: expected = addresses
            self.assertEqual(addresses, expected, rule)

    def test_discarded_pc_relative(self):
        for section, tombstone in [('.debug_info', 0), ('.debug_ranges', 1)]:
            obj = self.obj('pc', '.section .text.live,"ax"\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ndead: ret\n.section ' + section + ',"",@progbits\n.long dead - . + 7\n.quad dead - . + 9\n')
            for flavor in ['bald', 'ld.lld']:
                result, path = self.link(flavor, [obj], ['--gc-sections', '-e', '_start'])
                self.assertEqual(result.returncode, 0, result.stderr)
                data = elf(path)['sections'][section][1]
                self.assertEqual(data[:12], struct.pack('<Iq', tombstone, tombstone) if flavor == 'bald' else struct.pack('<Iq', 7, 5))

if __name__ == '__main__': unittest.main()
