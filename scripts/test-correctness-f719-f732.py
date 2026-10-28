#!/usr/bin/env python3
"""Reference and output regressions for weak TLS, image bounds and dynamic metadata.

Usage: test-correctness-f719-f732.py PATH/TO/BALD [unittest selectors]
The binary can be universal; these tests select each personality by argv[0].
"""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Repairs(Audit):
    def successful(self, flavor, objects, flags=(), reference=False, output='out'):
        result, image = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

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
