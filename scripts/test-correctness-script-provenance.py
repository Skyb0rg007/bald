#!/usr/bin/env python3
"""F224-R8/R10: retained expressions, partial-link rebasing and relocation users."""
from pathlib import Path
import shlex
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


def symbol(path, wanted='chosen'):
    image = elf(path)
    data = image['data']
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    strings = headers[names]
    section_names = data[strings[4]:strings[4] + strings[5]]
    for header in headers:
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        labels = data[strings[4]:strings[4] + strings[5]]
        for at in range(header[4], header[4] + header[5], header[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, at)
            if labels[name:].split(b'\0', 1)[0] == wanted.encode():
                section = ('ABS' if index == 0xfff1 else
                           section_names[headers[index][0]:].split(b'\0', 1)[0].decode())
                return section, value
    raise AssertionError(f'missing {wanted}')


class Provenance(Audit):
    def fixture(self, consumer=False):
        source = '.text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n'
        if consumer:
            source += '.data\n.globl pointer\npointer: .quad chosen\n'
        return self.obj('entry', source)

    def test_retained_expression_edits_and_restore(self):
        obj = self.fixture()
        script = self.root / 'layout.ld'
        response = self.root / 'layout.rsp'
        response.write_text(shlex.join(['-T', str(script)]) + '\n')
        expressions = ['. + 1', '1 + .', '. - 2', '. | 16', '. & ~15', '. ^ 16',
                       'start - .', 'start + .', '. + .', 'ABSOLUTE(.) + 1',
                       'ABSOLUTE(. - 2)', '. - start', 'start + 2',
                       'ABSOLUTE(start) - 2', 'ABSOLUTE(start) - 0',
                       'ABSOLUTE(start) - start', 'ABSOLUTE(start) + 2',
                       'ABSOLUTE(ABSOLUTE(start) - 2)']
        for flavor in ['bald', 'ld.lld']:
            for position in ['before', 'text', 'data', 'reset', 'body']:
                for expression in expressions:
                    with self.subTest(flavor=flavor, position=position, expression=expression):
                        assignment = f'chosen = {expression}; '
                        text = 'SECTIONS { . = 0x400000; '
                        if position == 'before':
                            text += assignment
                        text += '.text : { start = .; *(.text) '
                        text += (assignment if position == 'body' else '') + '} '
                        if position == 'data':
                            text += '. = ALIGN(0x1000); .data : { LONG(1); } '
                        if position == 'reset':
                            text += '. = 0x500000; '
                        text += ('' if position in ['body', 'before'] else assignment) + '}'
                        script.write_text(text + '\n')
                        reference, expected = self.link(flavor, [obj], ['-T', script],
                                                        reference=True, output='reference')
                        good = reference.returncode == 0
                        ordinary, image = self.link(flavor, [obj], ['-T', script], output='ordinary')
                        self.assertEqual(ordinary.returncode == 0, good, ordinary.stderr)
                        if good:
                            self.assertEqual(symbol(image), symbol(expected))
                        flags = ['@' + str(response)]
                        image, _ = self.compare(flavor, [obj], flags, success=good)
                        image, log = self.compare(flavor, [obj], flags, success=good)
                        if good:
                            # Incremental links reserve section space, so dot
                            # values can differ from an ordinary reference link.
                            self.assertEqual(symbol(image)[0], symbol(expected)[0])
                            self.assertEqual(self.tool([image]).returncode, 7)
                            self.assertIn('null-link:', log)
                # Invalid parser edits preserve a previous image when available;
                # returning to a known valid expression must reproduce fresh bytes.
                script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } chosen = .; }\n')
                image, _ = self.compare(flavor, [obj], ['@' + str(response)])
                before = image.read_bytes()
                script.write_text('SECTIONS { chosen = ; }\n')
                self.compare(flavor, [obj], ['@' + str(response)], success=False)
                script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } chosen = .; }\n')
                image, _ = self.compare(flavor, [obj], ['@' + str(response)])
                self.assertEqual(image.read_bytes(), before)

    def test_partial_link_rebasing_and_absolute_relocation_consumer(self):
        obj = self.fixture(consumer=True)
        partial_script = self.root / 'partial.ld'
        final_script = self.root / 'final.ld'
        final_script.write_text('SECTIONS { . = 0x600000; .text : { *(.text) } '
                                '. = ALIGN(0x1000); .data : { *(.data) } }\n')
        for flavor in ['bald', 'ld.lld']:
            for expression in ['. + 3', '3 + .', '. - 0', 'start - .',
                               'ABSOLUTE(.) + 3', 'ABSOLUTE(start) - 2',
                               'ABSOLUTE(start) - start', 'ABSOLUTE(ABSOLUTE(start) - 2)']:
                with self.subTest(flavor=flavor, expression=expression):
                    partial_script.write_text('SECTIONS { .text : { start = .; *(.text) } '
                                              f'chosen = {expression}; .data : {{ *(.data) }} }}\n')
                    partials = []
                    finals = []
                    for reference, label in [(True, 'reference'), (False, 'candidate')]:
                        result, partial = self.link(flavor, [obj], ['-r', '-T', partial_script],
                                                    reference=reference, output=label + '.o')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        partials.append(symbol(partial))
                        result, image = self.link(flavor, [partial], ['-T', final_script],
                                                  reference=reference, output=label)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        decoded = symbol(image)
                        pointer = struct.unpack_from('<Q', elf(image)['sections']['.data'][1])[0]
                        self.assertEqual(pointer, decoded[1])
                        self.assertEqual(self.tool([image]).returncode, 7)
                        finals.append(decoded)
                    self.assertEqual(partials[0], partials[1])
                    self.assertEqual(finals[0], finals[1])


if __name__ == '__main__':
    unittest.main()
