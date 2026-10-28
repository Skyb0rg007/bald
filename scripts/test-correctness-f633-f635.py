#!/usr/bin/env python3
"""Mach-O symbol displacement, weak roots, and option-ordered autolinks."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


class MachoRepairs(Audit):
    def flags(self, arch):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13',
                '-dylib', '-no_uuid', '-no_fixup_chains']

    def test_symbol_offsets_follow_symbol_after_reordering(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('offset-' + arch, '''.text
.globl _fn
_fn: ret
.section __DATA,__data
.globl _arr,_arr2,_arr3,_p,_q,_far
_arr: .quad 11
_arr2: .quad 22
_arr3: .quad 33
_p: .quad _arr+12
_q: .quad _arr2-4
_far: .quad _fn+16
.subsections_via_symbols
''', arch + '-apple-macos13')
            order = self.root/'order'
            order.write_text('_arr3\n_arr2\n_arr\n')
            for dead in [[], ['-dead_strip']]:
                for reference in [True, False]:
                    result, image = self.link('ld64.lld', [obj],
                        [*self.flags(arch), '-order_file', order, *dead], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    parsed = macho(image)
                    symbols = parsed['symbols']
                    address, _, _, data = parsed['sections'][('__DATA', '__data')]
                    for pointer, target, offset in [('_p','_arr',12),('_q','_arr2',-4),('_far','_fn',16)]:
                        got = struct.unpack_from('<Q', data, symbols[pointer][3]-address)[0]
                        self.assertEqual(got, symbols[target][3]+offset, (arch, reference, pointer))

    def test_dead_strip_no_dead_strip_weak_losers(self):
        for arch in ['arm64', 'x86_64']:
            source = '''.section __DATA,__foo,regular,no_dead_strip
.globl _lbl
.weak_definition _lbl
.private_extern _lbl
_lbl: .quad _proto
.section __DATA,__data
.globl _proto
.weak_definition _proto
.private_extern _proto
_proto: .quad 1,2,3
.subsections_via_symbols
'''
            objects = [self.obj(f'weak-{arch}-{i}', source, arch+'-apple-macos13') for i in range(2)]
            for reference in [True, False]:
                result, image = self.link('ld64.lld', objects, [*self.flags(arch), '-dead_strip'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(macho(image)['sections'][('__DATA','__foo')][1], 8)

    def test_autolinks_order_frameworks_then_option_name(self):
        arch = 'arm64'
        provider = self.obj('provider', '.text\n.globl _dup\n_dup: ret\n', arch+'-apple-macos13')
        sub = self.root/'sub'
        sub.mkdir()
        framework = self.root/'B.framework'
        framework.mkdir()
        for path, install in [('libA.dylib','/x/libA.dylib'), ('sub/libAA.dylib','/x/libAA.dylib'),
                              ('libB.dylib','/x/libB.dylib'),('B.framework/B','/x/B.framework/B')]:
            r, _ = self.link('ld64.lld', [provider], [*self.flags(arch), '-install_name', install], output=path, reference=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        for options, expected in [('.linker_option "-lA"\n.linker_option "-framework","B"',
                                   ['/x/B.framework/B','/x/libA.dylib']),
                                  ('.linker_option "-lB"\n.linker_option "-lAA"',
                                   ['/x/libAA.dylib','/x/libB.dylib'])]:
            obj = self.obj('autolink', options+'\n.data\n.globl _ptr\n_ptr: .quad _dup\n', arch+'-apple-macos13')
            for reference in [True, False]:
                result, image = self.link('ld64.lld', [obj], [*self.flags(arch), '-L', sub, '-L', self.root, '-F',self.root], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                dylibs = []
                for command, data in macho(image)['commands']:
                    if command == 0xc:
                        offset = struct.unpack_from('<I',data,8)[0]
                        dylibs.append(data[offset:].split(b'\0',1)[0].decode())
                self.assertEqual(dylibs, expected[:1])


if __name__ == '__main__':
    unittest.main()
