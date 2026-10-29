#!/usr/bin/env python3
"""GNU PE binary-input and section-address compatibility, including cache replay."""
import argparse
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binary', type=Path, required=True)
args, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


def symbols(image):
    data = image.data
    table, count = struct.unpack_from('<II', data, image.nt + 12)
    strings = table + count * 18
    result = {}
    index = 0
    while index < count:
        at = table + index * 18
        name = data[at:at+8]
        if name[:4] == bytes(4):
            offset = strings + struct.unpack_from('<I', name, 4)[0]
            name = data[offset:].split(b'\0', 1)[0]
        else:
            name = name.rstrip(b'\0')
        value, section = struct.unpack_from('<Ih', data, at+8)
        if section > 0:
            value += list(image.sections.values())[section-1][1] + image.base
        result[name] = (value, section)
        index += 1 + data[at+17]
    return result


class Policy(Audit):
    binary = args.binary.resolve()

    def pe_link(self, target, flags, reference=False, warm=False, output='out'):
        emulation = 'i386pep' if target == 'x64' else 'i386pe'
        if reference:
            driver = 'x86_64-w64-mingw32-ld' if target == 'x64' else 'i686-w64-mingw32-ld'
            image = self.root / ('reference-' + output)
            result = self.tool([driver, '-e', 'mainCRTStartup', *flags, '-o', image])
        else:
            result, image = self.link('bald', [], ['-m', emulation, '-e', 'mainCRTStartup', *flags],
                                      warm=warm, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Pe(image), result

    def entry(self, target):
        return self.obj('entry', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.byte 1\n.bss\n.space 8\n',
                        'x86_64-w64-windows-gnu' if target == 'x64' else 'i686-w64-windows-gnu')

    def test_binary_bytes_symbols_and_mode_reset(self):
        for target in ['x64', 'x86']:
            entry = self.entry(target)
            (self.root / 'blobs').mkdir(exist_ok=True)
            for name, payload in [('blob.bin', b'abc\0def'), ('blobs/a-b.\u00e9', bytes(range(256))),
                                  ('empty.bin', b''), ('raw.def', b'not a module definition'),
                                  ('magic.bin', b'MZ\0\0!<arch>\n\x7fELF')]:
                (self.root / name).write_bytes(payload)
                flags = ['-b', 'binary', name, '-b', 'pe-x86-64' if target == 'x64' else 'pe-i386', entry]
                stem = ''.join(chr(c) if chr(c).isascii() and chr(c).isalnum() else '_' for c in name.encode())
                prefix = ('_binary_' + stem + '_').encode()
                for reference in [True, False]:
                    image, _ = self.pe_link(target, flags, reference)
                    syms = symbols(image)
                    start = syms[prefix+b'start'][0] - image.base
                    end = syms[prefix+b'end'][0] - image.base
                    self.assertEqual(end-start, len(payload))
                    self.assertEqual(syms[prefix+b'size'], (len(payload), -1))
                    self.assertEqual(bytes(image.memory[start:end]), payload)

    def test_binary_retained_edits_and_null_match_fresh(self):
        entry = self.entry('x64')
        blob = self.root / 'blob.bin'
        flags = ['-m', 'i386pep', '-e', 'mainCRTStartup', entry, '-b', 'binary', 'blob.bin']
        for payload in [b'abc', b'abc', b'xyz', b'longer-payload', b'longer-payload']:
            if not blob.exists() or blob.read_bytes() != payload:
                blob.write_bytes(payload)
            image, stderr = self.compare('bald', [], flags)
            pe = Pe(image)
            start = symbols(pe)[b'_binary_blob_bin_start'][0] - pe.base
            self.assertEqual(bytes(pe.memory[start:start+len(payload)]), payload)
        self.assertIn('null-link:', stderr)

    def test_binary_script_inputs(self):
        entry = self.entry('x64')
        (self.root / 'blob.bin').write_bytes(b'script-payload')
        (self.root / 'inputs.ld').write_text('TARGET(binary) INPUT(blob.bin)')
        image, _ = self.pe_link('x64', [entry, 'inputs.ld'])
        start = symbols(image)[b'_binary_blob_bin_start'][0] - image.base
        self.assertEqual(bytes(image.memory[start:start+14]), b'script-payload')

    def test_lld_keeps_binary_refusal(self):
        entry = self.entry('x64')
        (self.root / 'blob.bin').write_bytes(b'blob')
        result, _ = self.link('ld.lld', [], ['-m', 'i386pep', entry, '-b', 'binary', 'blob.bin'])
        self.assertNotEqual(result.returncode, 0)

    def test_section_starts_and_aliases(self):
        for target, base in [('x64', 0x140000000), ('x86', 0x400000)]:
            entry = self.entry(target)
            for flags in [['-Ttext', hex(base+0x5000)],
                          ['-Tdata', hex(base+0x8000), '-Tbss', hex(base+0xa000)],
                          ['--section-start=.data='+hex(base+0x3000), '-Ttext='+hex(base+0x8000)],
                          ['-Ttext', hex(base+0x3000), '-Ttext', hex(base+0x6000)],
                          ['--section-start=.absent='+hex(base+0x7000)]]:
                reference, _ = self.pe_link(target, [entry, *flags], True)
                candidate, _ = self.pe_link(target, [entry, *flags])
                for name in [b'.text', b'.data', b'.bss']:
                    self.assertEqual(candidate.sections[name][1], reference.sections[name][1], (target, flags, name))
                self.assertEqual(symbols(candidate)[b'mainCRTStartup'][0], symbols(reference)[b'mainCRTStartup'][0])

    def test_section_starts_retained_and_changed_commands(self):
        entry = self.entry('x64')
        for address in [0x140005000, 0x140005000, 0x140008000, 0x140008000]:
            image, stderr = self.compare('bald', [entry], ['-m', 'i386pep', '-e', 'mainCRTStartup', '-Ttext', hex(address)])
            pe = Pe(image)
            self.assertEqual(pe.base + pe.sections[b'.text'][1], address)
        self.assertIn('null-link:', stderr)

    def test_small_alignment_reverse_placements_preserve_file_extent(self):
        for target, base in [('x64', 0x140000000), ('x86', 0x400000)]:
            entry = self.entry(target)
            flags = [entry, '--section-alignment', '0x200', '--file-alignment', '0x200',
                     '-Ttext', hex(base+0x1000), '-Tdata', hex(base+0x400)]
            for reference in [True, False]:
                image, _ = self.pe_link(target, flags, reference)
                self.assertEqual(image.sections[b'.text'][1], 0x1000)
                self.assertEqual(image.sections[b'.data'][1], 0x400)
                for name in [b'.text', b'.data']:
                    if not reference:
                        self.assertEqual(image.sections[name][1], image.sections[name][3])
                self.assertEqual(image.memory[0x1000], 0xc3)
                self.assertEqual(image.memory[0x400], 1)

    def test_section_addresses_relocations_and_rebasing(self):
        for target, base, width in [('x64', 0x140000000, 8), ('x86', 0x400000, 4)]:
            source = '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.globl pointer\npointer: ' + ('.quad' if width == 8 else '.long') + ' mainCRTStartup\n'
            entry = self.obj('pointers', source, 'x86_64-windows-gnu' if width == 8 else 'i686-windows-gnu')
            for reference in [True, False]:
                image, _ = self.pe_link(target, [entry, '-Ttext', hex(base+0x8000), '-Tdata', hex(base+0x3000)], reference)
                pointer = symbols(image)[b'pointer'][0] - image.base
                self.assertEqual(image.integer(pointer), base+0x8000)
                self.assertIn(pointer, image.rebase(0x200000))
                self.assertEqual(image.integer(pointer), base+0x208000)
                addresses = [row[1] for row in image.sections.values()]
                self.assertEqual(addresses, sorted(addresses))

    def test_binary_input_with_explicit_section_address(self):
        for target, base, width in [('x64', 0x140000000, 8), ('x86', 0x400000, 4)]:
            source = '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.globl pointer\npointer: ' + ('.quad' if width == 8 else '.long') + ' _binary_blob_bin_start\n'
            entry = self.obj('combined', source, 'x86_64-windows-gnu' if width == 8 else 'i686-windows-gnu')
            (self.root / 'blob.bin').write_bytes(b'combined-payload')
            for reference in [True, False]:
                image, _ = self.pe_link(target, [entry, '-Tdata', hex(base+0x9000), '-b', 'binary', 'blob.bin'], reference)
                values = symbols(image)
                start = values[b'_binary_blob_bin_start'][0] - image.base
                pointer = values[b'pointer'][0] - image.base
                self.assertEqual(image.sections[b'.data'][1], 0x9000)
                self.assertEqual(bytes(image.memory[start:start+16]), b'combined-payload')
                self.assertEqual(image.integer(pointer), start+base)

    def test_section_overlap_and_below_base_fail_without_publishing_image(self):
        entry = self.entry('x64')
        output = self.root / 'out'
        for flags in [['-Ttext', '0x140005000', '-Tdata', '0x140005000'],
                      ['-Ttext', '0x140000000'], ['-Ttext', '0x1000'],
                      ['-Ttext', '0x140005003'],
                      ['-Ttext', '0x240005000']]:
            output.write_bytes(b'previous-image')
            result, _ = self.link('bald', [entry], ['-m', 'i386pep', '-e', 'mainCRTStartup', *flags])
            self.assertNotEqual(result.returncode, 0, flags)
            self.assertTrue(not output.exists() or output.read_bytes() == b'previous-image')


if __name__ == '__main__':
    unittest.main()
