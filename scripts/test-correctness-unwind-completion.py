#!/usr/bin/env python3
"""F41 personality encodings, shared CIE ownership and executable unwinding."""
import itertools
import os
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit
from correctness_unwind import check_header, frames
from script_support import require_linux_x86_64


class Personalities(Audit):
    def setUp(self):
        super().setUp()
        self.cross = Path(os.environ.get('BALD_CORRECTNESS_CROSS',
                         'target/correctness-cross/binutils-2.44')).resolve()

    def gnu(self, objects, flags, big, output='gnu'):
        import subprocess
        target = 'powerpc64' if big else 'powerpc64le'
        tool = self.cross / f'usr/bin/{target}-linux-gnu-ld'
        self.assertTrue(tool.exists())
        path = self.root / output
        result = subprocess.run(list(map(str, [tool, *flags, *objects, '-o', path])),
                                cwd=self.root, capture_output=True, timeout=90,
                                env=dict(os.environ, BALD_CACHE='off', LD_LIBRARY_PATH=
                                         str(self.cross / 'usr/lib/x86_64-linux-gnu')))
        return result, path

    def provider(self, abi):
        if abi == 1:
            return ('.section .opd,"aw",@progbits\n.balign 8\n.globl personality\n'
                    '.type personality,@function\npersonality: .quad .Lpersonality,.TOC.@tocbase,0\n'
                    '.text\n.Lpersonality: blr\n')
        return '.text\n.globl personality\n.type personality,@function\npersonality: blr\n'

    def input(self, abi, encoding, binding, big, both=True):
        source = f'.abiversion {abi}\n'
        if binding == 'local':
            source += self.provider(abi)
        elif binding == 'weak':
            source += '.weak personality\n'
        operand = 'personality'
        if encoding & 128:
            operand = 'DW.ref.personality'
            source += '.section .data.rel.ro,"aw",@progbits\n.balign 8\n'
            source += 'DW.ref.personality: .quad personality\n'
        for label in ['keep', 'drop'] if both else ['keep']:
            source += (f'.section .text.{label},"ax",@progbits\n.globl code_{label}\n'
                       f'.type code_{label},@function\ncode_{label}:\n.cfi_startproc\n'
                       f'.cfi_personality {encoding},{operand}\n.cfi_lsda 0x1b,.Llsda_{label}\n'
                       f'nop\nblr\n.cfi_endproc\n.size code_{label},.-code_{label}\n'
                       f'.section .gcc_except_table,"a",@progbits\n.Llsda_{label}: .byte 0xff,0xff,1,0\n')
        return self.obj('frames', source, 'powerpc64-linux-gnu' if big else 'powerpc64le-linux-gnu')

    def inspect(self, path, binding, expected_fdes):
        elf, cies, fdes = frames(path)
        check_header(elf, fdes)
        symbols = elf.symbols()
        expected_pcs = {symbols['code_keep'][0]}
        if expected_fdes == 2:
            expected_pcs.add(symbols['code_drop'][0])
        owned = [record for record in fdes if record['pc'] in expected_pcs]
        self.assertEqual(len(owned), expected_fdes)
        self.assertEqual(len({record['cie'] for record in owned}), 1)
        self.assertEqual({record['pc'] for record in owned}, expected_pcs)
        for record in fdes:
            if record not in owned:
                self.assertIsNone(cies[record['cie']]['personality'])
                glink = symbols.get('__glink_PLTresolve')
                self.assertIsNotNone(glink)
                self.assertEqual(record['pc'], glink[0])
                self.assertEqual(record['extent'], 56)
                self.assertIsNone(record['lsda'])
        for record in owned:
            self.assertEqual(record['extent'], 8)
            self.assertIsNotNone(record['lsda'])
            lsda, indirect, _ = record['lsda']
            self.assertFalse(indirect)
            self.assertEqual(elf.bytes_at(lsda, 4), b'\xff\xff\x01\0')
        cie = cies[owned[0]['cie']]
        encoding, target, indirect, field, _ = cie['personality']
        self.assertIn(encoding, [0, 4, 0x14, 0x1c, 0x9b, 0x9c])
        location = target if indirect else field
        relocations = []
        all_relocations = []
        dynamic = elf.sections.get('.dynsym')
        names = elf.section_bytes(elf.headers[dynamic[6]]) if dynamic else b''
        for section in elf.headers:
            if section[1] != 4:
                continue
            for offset, info, addend in struct.iter_unpack(elf.endian + 'QQq', elf.section_bytes(section)):
                index, kind = info >> 32, info & 0xffffffff
                name = ''
                if index:
                    row = struct.unpack_from(elf.endian + 'IBBHQQ', elf.data, dynamic[4] + index * 24)
                    name = elf.string(names, row[0])
                all_relocations.append((offset, kind, name, addend))
                if offset == location:
                    relocations.append((kind, name, addend))
        if binding == 'import':
            if not any(name == 'personality' and kind in [20, 38, 43] for kind, name, _ in relocations):
                # GNU may use a canonical PLT function pointer and emit its own
                # glink FDE. Bald's absolute-import repair uses GOT indirection.
                symbol = elf.symbols(dynamic=True)['personality']
                self.assertFalse(indirect)
                self.assertNotEqual(target, 0)
                self.assertEqual(symbol[0], target)
                self.assertTrue(any(kind == 21 and name == 'personality'
                                    for _, kind, name, _ in all_relocations))
        else:
            if indirect:
                target = int.from_bytes(elf.bytes_at(target, 8), 'big' if elf.endian == '>' else 'little')
            expected = symbols['personality'][0] if binding == 'local' else 0
            for kind, name, addend in relocations:
                if kind == 22:  # R_PPC64_RELATIVE, evaluated at link base zero.
                    self.assertEqual(name, '')
                    target = addend
                else:
                    self.assertIn(kind, [20, 38, 43])
                    self.assertEqual(name, 'personality')
                    self.assertEqual(addend, 0)
                    target = expected
            self.assertEqual(target, expected)
        return encoding

    def test_f41_ppc64_abi_endian_personality_widths_and_shared_cies(self):
        for abi, big, encoding, binding, mode in itertools.product([1, 2], [False, True],
                [0, 4, 0x9b, 0x9c], ['local', 'import', 'weak'], ['executable', 'shared', 'pie']):
            obj = self.input(abi, encoding, binding, big)
            objects = [obj]
            if binding == 'import':
                provider = self.obj('provider', f'.abiversion {abi}\n' + self.provider(abi),
                                    'powerpc64-linux-gnu' if big else 'powerpc64le-linux-gnu')
                result, library = self.gnu([provider], ['-shared'], big, 'personality.so')
                self.assertEqual(result.returncode, 0, result.stderr)
                objects.append(library)
            for collected in [False, True]:
                flags = ['--eh-frame-hdr', '-e', 'code_keep', *(['--gc-sections'] if collected else []),
                         *(['-shared'] if mode == 'shared' else ['-pie'] if mode == 'pie' else [])]
                for flavor in ['gnu', 'lld-reference', 'bald', 'ld.lld']:
                    with self.subTest(abi=abi, big=big, encoding=encoding, binding=binding,
                                      collected=collected, flavor=flavor, mode=mode):
                        if flavor == 'gnu':
                            result, path = self.gnu(objects, flags, big)
                        else:
                            result, path = self.link('ld.lld' if flavor == 'lld-reference' else flavor,
                                                     objects, flags, reference=flavor == 'lld-reference')
                        if abi == 1 and flavor == 'lld-reference':
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(b'ABI version 1 is not supported', result.stderr)
                            continue
                        if abi == 1 and not big and flavor in ['bald', 'ld.lld']:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(b'ELFv1', result.stderr)
                            continue
                        unsupported_abs = encoding in [0, 4] and mode != 'executable' and binding == 'local'
                        lld_shared_abs = flavor == 'lld-reference' and encoding in [0, 4] and mode == 'shared'
                        if (flavor in ['bald', 'ld.lld'] and unsupported_abs) or (flavor == 'lld-reference' and unsupported_abs) or lld_shared_abs:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn(b'R_PPC64_ADDR64', result.stderr)
                            self.assertIn(b'recompile with -fPIC', result.stderr)
                            continue
                        self.assertEqual(result.returncode, 0, result.stderr)
                        # Both exported functions remain live in a shared library.
                        self.inspect(path, binding, 1 if collected and mode != 'shared' else 2)

    def test_f41_partial_pruning_and_retained_encoding_provider_edits(self):
        for abi, big in [(1, True), (2, False), (2, True)]:
            target = 'powerpc64-linux-gnu' if big else 'powerpc64le-linux-gnu'
            provider = self.obj('provider', f'.abiversion {abi}\n' + self.provider(abi), target)
            result, library = self.gnu([provider], ['-shared'], big, 'personality.so')
            self.assertEqual(result.returncode, 0, result.stderr)
            for binding, encoding in itertools.product(['local', 'import', 'weak'], [0, 0x9c]):
                obj = self.input(abi, encoding, binding, big)
                for reference in [True, False]:
                    flags = ['-r', '--unique=.text.*']
                    result, first = self.gnu([obj], flags, big, 'first.o') if reference else self.link('bald', [obj], flags, output='first.o')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result, second = self.link('bald', [first], flags, output='second.o')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    objects = [second, *([library] if binding == 'import' else [])]
                    flags = ['--eh-frame-hdr', '-e', 'code_keep', '--gc-sections']
                    for flavor in ['gnu', 'bald', 'ld.lld']:
                        result, image = self.gnu(objects, flags, big) if flavor == 'gnu' else self.link(flavor, objects, flags)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.inspect(image, binding, 1)
                        if binding == 'import' and encoding == 0 and flavor != 'gnu':
                            elf, cies, fdes = frames(image)
                            enc, slot, indirect, _, _ = cies[fdes[0]['cie']]['personality']
                            self.assertEqual(enc, 0x9c)
                            self.assertTrue(indirect)
                            got = elf.sections['.got']
                            self.assertGreaterEqual(slot, got[3])
                            self.assertLess(slot + 7, got[3] + got[5])
            for flavor in ['bald', 'ld.lld']:
                for encoding, binding, both in [(0, 'import', True), (0x9c, 'import', True),
                        (0x9b, 'weak', False), (4, 'local', False), (0, 'import', True)]:
                    obj = self.input(abi, encoding, binding, big, both=both)
                    objects = [obj, *([library] if binding == 'import' else [])]
                    image, _ = self.compare(flavor, objects,
                        ['--eh-frame-hdr', '-e', 'code_keep', '--gc-sections'])
                    self.inspect(image, binding, 1)

    def test_f41_identical_cie_bytes_keep_distinct_personality_relocations(self):
        for abi, big, encoding in itertools.product([1, 2], [False, True], [0, 4]):
            if abi == 1 and not big:
                continue
            target = 'powerpc64-linux-gnu' if big else 'powerpc64le-linux-gnu'
            objects = []
            for letter in ['A', 'B']:
                self.input(abi, encoding, 'local', big, both=False)
                source = (self.root / 'frames.s').read_text().replace('personality', 'persona' + letter)
                source = source.replace('.cfi_persona' + letter, '.cfi_personality')
                source = source.replace('code_keep', 'code_' + letter).replace('.text.keep', '.text.' + letter)
                objects.append(self.obj('identity' + letter, source, target))
            for partial, collected, flavor in itertools.product([False, True], [False, True], ['gnu', 'bald', 'ld.lld']):
                inputs = objects
                if partial:
                    result, obj = self.link('bald', inputs, ['-r', '--unique=.text.*'], output='identity.o')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    inputs = [obj]
                flags = ['--eh-frame-hdr', '-e', 'code_A', *(['--gc-sections'] if collected else [])]
                result, image = self.gnu(inputs, flags, big) if flavor == 'gnu' else self.link(flavor, inputs, flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                elf, cies, fdes = frames(image)
                check_header(elf, fdes)
                symbols = elf.symbols()
                live = ['A'] if collected else ['A', 'B']
                self.assertEqual(len(fdes), len(live))
                self.assertEqual(len({fde['cie'] for fde in fdes}), len(live))
                expected = {symbols['code_' + letter][0]: symbols['persona' + letter][0] for letter in live}
                for fde in fdes:
                    self.assertEqual(fde['extent'], 8)
                    self.assertEqual(elf.bytes_at(fde['lsda'][0], 4), b'\xff\xff\x01\0')
                    encoding, destination, indirect, _, _ = cies[fde['cie']]['personality']
                    self.assertFalse(indirect)
                    self.assertIn(encoding, [0, 4])
                    self.assertEqual(destination, expected[fde['pc']])

    def test_f41_native_throw_destructor_catch_and_partial_frames(self):
        require_linux_x86_64(self)
        (self.root / 'frames.cc').write_text('struct Guard { int *p; ~Guard(){++*p;} };\n'
            'extern "C" __attribute__((noinline)) void keep(int *p){Guard g{p}; throw 42;}\n'
            'extern "C" __attribute__((noinline)) void drop(int *p){Guard g{p}; throw 17;}\n')
        (self.root / 'main.cc').write_text('extern "C" void keep(int*); int main(){int n=0; '
            'try{keep(&n);}catch(int value){return value==42 && n==1 ? 0:91;}return 92;}\n')
        for name in ['frames', 'main']:
            self.checked(['clang++', '-ffunction-sections', '-fdata-sections', '-O1', '-c',
                          self.root / (name + '.cc'), '-o', self.root / (name + '.o')])
        from reference_lld import reference_lld
        for partial in [False, True]:
            obj = self.root / 'frames.o'
            if partial:
                result, obj = self.link('ld.lld', [obj], ['-r'], output='partial.o')
                self.assertEqual(result.returncode, 0, result.stderr)
                result, obj = self.link('ld.lld', [obj], ['-r'], output='partial2.o', reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            for reference in [True, False]:
                linker = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                result = self.tool(['clang++', '--ld-path=' + str(linker),
                                    *([] if reference else ['-Wl,--no-fork,--threads=1']),
                                    '-Wl,--gc-sections,--eh-frame-hdr', self.root / 'main.o', obj,
                                    '-o', self.root / 'throw'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.tool([self.root / 'throw']).returncode, 0)
                elf, _, fdes = frames(self.root / 'throw')
                check_header(elf, fdes)
                symbols = elf.symbols()
                self.assertIn(symbols['keep'][0], {fde['pc'] for fde in fdes})
                self.assertNotIn('drop', symbols)


if __name__ == '__main__':
    Personalities.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
