#!/usr/bin/env python3
"""F55-R5: size grammar, decoded artifacts, retained edits and nonpublication."""
from pathlib import Path
import shlex
import sys
import struct
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Sizes(Audit):
    def fixture(self, arch):
        obj = self.obj(arch, '.text\n.globl _main\n_main: ret\n.data\n_value: .quad 7\n',
                       arch + '-apple-macos11')
        base = ['-arch', arch, '-platform_version', 'macos', '11', '11', '-no_uuid']
        provider, _ = self.link('ld64.lld', [obj], [*base, '-dylib', '-install_name',
                              '/usr/lib/libSystem.B.dylib'], reference=True,
                              output='libSystem.dylib')
        self.assertEqual(provider.returncode, 0, provider.stderr)
        return obj, [*base, '-e', '_main', '-L', self.root, '-lSystem']

    def cases(self):
        yield ['-pagezero_size', '+1000'], False
        yield ['-headerpad', '20', '-headerpad', '+20'], False
        for option, value in [('-headerpad', '20'), ('-pagezero_size', '4000')]:
            for spelling in [value, '0x'+value, '0X'+value, '0']:
                yield [option, spelling], True
            for spelling in ['+'+value, '0x+'+value, ' '+value,
                             value+' ', '\u00a0'+value, '', '0x', '10000000000000000']:
                yield [option, spelling], False
        for section in ['__text', '__absent']:
            for value in ['1', '10', '0x10', '0X10', '1000']:
                yield ['-sectalign', '__TEXT', section, value], True
            for value in ['+10', '0x+10', '0', '3', 'ffffffff', '100000000', '10000000000']:
                yield ['-sectalign', '__TEXT', section, value], False
        yield ['-sectalign', '__TEXT', '__absent', '80000000'], True
        yield ['-sectalign', '__TEXT', '__absent', '100000000',
               '-sectalign', '__TEXT', '__absent', '10'], False

    def test_full_reference_grammar_and_emitted_alignment(self):
        for arch in ['x86_64', 'arm64']:
            obj, flags = self.fixture(arch)
            for options, good in self.cases():
                with self.subTest(arch=arch, options=options):
                    ref, reference = self.link('ld64.lld', [obj], [*flags, *options],
                                              reference=True, output='reference')
                    (self.root / 'out').unlink(missing_ok=True)
                    candidate, image = self.link('ld64.lld', [obj], [*flags, *options])
                    self.assertEqual(ref.returncode == 0, good, ref.stderr)
                    self.assertEqual(candidate.returncode == 0, good, candidate.stderr)
                    if good:
                        if options[0] == '-sectalign':
                            def alignments(path):
                                result = {}
                                for cmd, data in macho(path)['commands']:
                                    if cmd == 0x19:
                                        for i in range(struct.unpack_from('<I', data, 64)[0]):
                                            at = 72 + 80*i
                                            name = data[at:at+32]
                                            result[name] = struct.unpack_from('<I', data, at+52)[0]
                                return result
                            a, b = alignments(image), alignments(reference)
                            for key in a.keys() & b.keys():
                                self.assertEqual(a[key], b[key])
                        if options[0] == '-pagezero_size':
                            def pagezero(path):
                                return [struct.unpack_from('<QQ', data, 24)
                                        for cmd, data in macho(path)['commands']
                                        if cmd == 0x19 and data[8:24].split(b'\0')[0] == b'__PAGEZERO']
                            self.assertEqual(pagezero(image), pagezero(reference))
                        if options[0] == '-headerpad':
                            for path in [image, reference]:
                                data = path.read_bytes()
                                end = 32 + struct.unpack_from('<I', data, 20)[0]
                                offsets = []
                                for cmd, command in macho(path)['commands']:
                                    if cmd == 0x19:
                                        for i in range(struct.unpack_from('<I', command, 64)[0]):
                                            offset = struct.unpack_from('<I', command, 72+80*i+48)[0]
                                            if offset:
                                                offsets.append(offset)
                                self.assertGreaterEqual(min(offsets) - end, int(options[1].removeprefix('0x').removeprefix('0X'), 16))
                    else:
                        self.assertFalse(image.exists())
                        self.assertIn(options[0].encode(), candidate.stderr)

    def test_known_negative_size_reference_split(self):
        # Use negative zero to retain the sign mismatch without generating
        # the multi-gigabyte sparse reference images other negatives can cause.
        # General negative support also reaches checked layout arithmetic.
        for arch in ['x86_64', 'arm64']:
            obj, flags = self.fixture(arch)
            for options in [['-headerpad', '-0'], ['-pagezero_size', '-0']]:
                ref, _ = self.link('ld64.lld', [obj], [*flags, *options],
                                   reference=True, output='negative-reference')
                candidate, _ = self.link('ld64.lld', [obj], [*flags, *options])
                self.assertEqual(ref.returncode, 0, ref.stderr)
                self.assertNotEqual(candidate.returncode, 0)
                self.assertIn(options[0].encode(), candidate.stderr)

    def test_known_unaligned_pagezero_reference_split(self):
        obj, flags = self.fixture('arm64')
        options = ['-pagezero_size', '1000']
        ref, reference = self.link('ld64.lld', [obj], [*flags, *options],
                                    reference=True, output='rounding-reference')
        candidate, image = self.link('ld64.lld', [obj], [*flags, *options])
        self.assertEqual(ref.returncode, 0, ref.stderr)
        self.assertEqual(candidate.returncode, 0, candidate.stderr)
        def size(path):
            return next((struct.unpack_from('<Q', data, 32)[0]
                         for cmd, data in macho(path)['commands']
                         if cmd == 0x19 and data[8:24].split(b'\0')[0] == b'__PAGEZERO'), 0)
        self.assertEqual(size(reference), 0)
        self.assertEqual(size(image), 0x4000)

    def test_response_edits_retain_fresh_equivalence_and_previous_output(self):
        for arch in ['x86_64', 'arm64']:
            obj, flags = self.fixture(arch)
            response = self.root / 'sizes.rsp'
            allflags = [*flags, '@' + str(response)]
            for options, good in self.cases():
                response.write_text(shlex.join(options) + '\n')
                for _ in range(2):
                    image, log = self.compare('ld64.lld', [obj], allflags, success=good)
                if good:
                    self.assertIn('null-link:', log)
            # A failed edit must not affect the subsequent valid link.
            response.write_text('-headerpad 0X20\n')
            self.compare('ld64.lld', [obj], allflags)
            _, log = self.compare('ld64.lld', [obj], allflags)
            self.assertIn('null-link:', log)


if __name__ == '__main__':
    unittest.main()
