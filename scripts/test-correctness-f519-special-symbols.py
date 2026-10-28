#!/usr/bin/env python3
"""ELF optional/reserved symbol values, ownership and script diagnostics."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf


def symbols(parsed):
    row, data = parsed['sections']['.symtab']
    strings = parsed['sections']['.strtab'][1]
    result = {}
    for at in range(0, len(data), row[9]):
        name, info, other, index, value, size = struct.unpack_from(parsed['endian'] + 'IBBHQQ', data, at)
        result[strings[name:].split(b'\0', 1)[0].decode()] = (value, index, info >> 4, other & 3, info & 15)
    return result


class SpecialSymbols(Audit):
    def test_f543_lld_bss_start_has_exact_named_section_or_absolute_zero(self):
        for present in [False, True]:
            obj = self.obj('bss', '.globl _start\n_start: ret\n.data\n.quad __bss_start\n' +
                           ('.bss\n.space 8\n' if present else ''))
            for layout in ['default', 'zero-bss', 'override']:
                script = self.root / 'bss.ld'
                script.write_text('__bss_start = 0x1234;')
                for reference in [True, False]:
                    flags = [] if layout == 'default' else ['--section-start=.bss=0', '--image-base=0'] if layout == 'zero-bss' else ['-T', script]
                    result, image = self.link('ld.lld', [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, (present, layout, result.stderr))
                    parsed = elf(image)
                    value, index, binding, visibility, _ = symbols(parsed)['__bss_start']
                    if layout == 'override':
                        self.assertEqual((value, index), (0x1234, 0xfff1))
                    elif present:
                        bss = parsed['sections']['.bss'][0]
                        self.assertEqual(value, bss[3])
                        self.assertEqual(list(parsed['sections'])[index], '.bss')
                    else:
                        self.assertEqual((value, index), (0, 0xfff1))
                    self.assertEqual(struct.unpack_from('<Q', parsed['sections']['.data'][1])[0], value)

    def test_f544_only_lld_rejects_redefining_the_got_symbol(self):
        for use in ['none', 'weak', 'strong']:
            obj = self.obj('got', '.globl _start\n_start: ret\n' +
                           ('' if use == 'none' else '.data\n' + ('.weak _GLOBAL_OFFSET_TABLE_\n' if use == 'weak' else '') +
                            '.quad _GLOBAL_OFFSET_TABLE_\n'))
            for form in ['assignment', 'provide', 'hidden']:
                assignment = '_GLOBAL_OFFSET_TABLE_ = 0x1234'
                text = assignment + ';' if form == 'assignment' else (
                    ('PROVIDE_HIDDEN' if form == 'hidden' else 'PROVIDE') + '(' + assignment + ');')
                script = self.root / 'got.ld'
                script.write_text(text)
                for explicit in [False, True]:
                    for flavor in ['bald', 'ld.lld']:
                        for reference in [True, False]:
                            result, _ = self.link(flavor, [obj] if explicit else [obj, script],
                                                  ['-T', script] if explicit else [], reference=reference)
                            expected = flavor == 'bald' or form != 'assignment' and use == 'none'
                            self.assertEqual(result.returncode == 0, expected,
                                             (use, form, explicit, flavor, reference, result.stderr))
                            if not expected:
                                self.assertIn(b'cannot redefine linker defined symbol', result.stderr)


if __name__ == '__main__':
    SpecialSymbols.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
