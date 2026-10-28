#!/usr/bin/env python3
"""GNU MBIND identities, section metadata and loader headers, including -r."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--reference', default='ld')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()
FLAG, BASE = 0x01000000, 0x6474e555


def image(path):
    data = path.read_bytes()
    wide, order = data[4] == 2, '<' if data[5] == 1 else '>'
    header = struct.unpack_from(order + ('HHIQQQIHHHHHH' if wide else 'HHIIIIIHHHHHH'), data, 16)
    _, _, _, entry, phoff, shoff, _, _, phsize, phnum, shsize, shnum, names = header
    rows = [struct.unpack_from(order + ('IIQQQQIIQQ' if wide else '10I'), data, shoff + i * shsize)
            for i in range(shnum)]
    strings = data[rows[names][4]:rows[names][4] + rows[names][5]]
    sections = [(strings[row[0]:].split(b'\0', 1)[0].decode(), row,
                 data[row[4]:row[4] + row[5]] if row[1] != 8 else b'') for row in rows]
    programs = []
    for i in range(phnum):
        row = struct.unpack_from(order + ('II6Q' if wide else '8I'), data, phoff + i * phsize)
        programs.append(row if wide else (row[0], row[6], *row[1:6], row[7]))
    return sections, programs, entry


class Mbind(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-mbind-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def run_tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                              env=dict(os.environ, BALD_CACHE='off'), timeout=60)

    def checked(self, args):
        result = self.run_tool(args)
        self.assertEqual(result.returncode, 0, (args, result.stderr.decode(errors='replace')))
        return result

    def assemble(self, name, source, bits=64):
        assembly = self.root / (name + '.s')
        assembly.write_text(source)
        obj = assembly.with_suffix('.o')
        self.checked(['as', '--64' if bits == 64 else '--32', assembly, '-o', obj])
        return obj

    def link(self, inputs, flags=(), reference=False, bits=64):
        output = self.root / ('reference' if reference else 'candidate')
        command = [ARGS.reference if reference else ARGS.bald]
        if not reference:
            command += ['--no-fork', '--threads=1']
        self.checked([*command, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386',
                      '-e', '_start', *flags, *inputs, '-o', output])
        return output

    def snapshot(self, path, paged=True, partial=False):
        sections, programs, _ = image(path)
        selected = [(name, row, data) for name, row, data in sections if row[2] & FLAG]
        headers = [row for row in programs if BASE <= row[0] <= BASE + 4096]
        self.assertEqual(len(headers), len(selected) if paged and not partial else 0)
        for name, row, data in selected:
            self.assertTrue(row[2] & 2, name)
            if paged and not partial:
                self.assertEqual(row[3] % row[8], 0, (name, row))
                matching = [p for p in headers if p[0] == BASE + row[7] and p[3] == row[3]]
                self.assertEqual(len(matching), 1, (name, row, headers))
                p = matching[0]
                self.assertEqual(p[1], 4 | (row[2] & 1) * 2 | (row[2] & 4) // 4)
                self.assertEqual(p[2], row[4])
                self.assertEqual(p[5], row[5] if row[1] != 8 else 0)
                self.assertEqual(p[6], 0 if row[1] == 8 and row[2] & 0x400 else row[5])
                self.assertEqual(p[7], row[8])
        return sorted((name, row[1], row[2] & ~0x200, row[5], row[7], row[8], data)
                      for name, row, data in selected)

    def pair(self, inputs, flags=(), bits=64, paged=True, partial=False, execute=False):
        expected = self.link(inputs, flags, True, bits)
        expected_facts = self.snapshot(expected, paged, partial)
        actual = self.link(inputs, flags, False, bits)
        self.assertEqual(self.snapshot(actual, paged, partial), expected_facts)
        if execute:
            for output in [expected, actual]:
                self.assertEqual(subprocess.run([output], timeout=10).returncode, 42)
        return actual

    def entry(self, bits=64):
        if bits == 64:
            return '.text\n.globl _start\n_start: mov node0(%rip),%edi\nadd node3(%rip),%edi\nmov $60,%eax\nsyscall\n'
        return '.text\n.globl _start\n_start: call 1f\n1:pop %ecx\nmov node0-1b(%ecx),%ebx\nadd node3-1b(%ecx),%ebx\nmov $1,%eax\nint $0x80\n'

    def data(self):
        return ('.section .mbind.data,"adw",@progbits,0\n.globl node0\n.hidden node0\nnode0:.long 20\n'
                '.section .mbind.data,"adw",@progbits,3\n.globl node3\n.hidden node3\nnode3:.long 22\n')

    def test_native_final_partial_and_relinked_images(self):
        for bits in [32, 64]:
            obj = self.assemble('native' + str(bits), self.entry(bits) + self.data(), bits)
            for flags in [[], ['-pie', '--no-dynamic-linker'], ['-shared']]:
                with self.subTest(bits=bits, flags=flags):
                    self.pair([obj], flags, bits, execute=True)
            partial = self.pair([obj], ['-r'], bits, partial=True)
            retained = self.root / ('partial' + str(bits) + '.o')
            partial.rename(retained)
            self.pair([retained], bits=bits, execute=True)

    def test_permissions_names_nobits_and_node_coalescing(self):
        sources = []
        for i in range(2):
            body = self.entry() if i == 0 else ''
            body += self.data() if i == 0 else ''
            for node in [0, 3]:
                for stem, flags, kind, payload in [('a', 'ad', 'progbits', '.byte 4'),
                                                  ('b', 'adx', 'progbits', 'ret'),
                                                  ('c', 'adw', 'nobits', '.space 7')]:
                    body += f'.section .mbind.custom{stem},"{flags}",@{kind},{node}\n{payload}\n'
            sources.append(self.assemble('classes' + str(i), body))
        for flags in [[], ['-shared'], ['-r']]:
            self.pair(sources, flags, partial='-r' in flags)

    def test_common_pages_and_nonpaged_links(self):
        obj = self.assemble('pages', self.entry() + self.data())
        for flags in [[], ['-z', 'max-page-size=65536'], ['-z', 'common-page-size=65536']]:
            self.pair([obj], flags, execute=True)
        for maximum in [1, 64]:
            self.pair([obj], ['-z', f'max-page-size={maximum}'])
        for flag in ['-n', '-N']:
            self.pair([obj], [flag], paged=False, execute=True)

    def test_script_claims_and_garbage_collection(self):
        obj = self.assemble('script', self.entry() + self.data() +
                            '.section .mbind.unused,"ad",@progbits,7\n.byte 99\n')
        self.pair([obj], ['--gc-sections'], execute=True)
        script = self.root / 'mbind.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } .nodes : { *(.mbind.data) } }')
        self.pair([obj], ['-T', script])

    def test_explicit_program_headers_override_automatic_segments(self):
        obj = self.assemble('explicit', self.entry() + self.data())
        script = self.root / 'headers.ld'
        script.write_text('PHDRS { image PT_LOAD FLAGS(7); } '
                          'SECTIONS { . = 0x400000; .text : { *(.text) } :image '
                          '.nodes : { *(.mbind.data) } :image }')
        self.pair([obj], ['-T', script], paged=False)

    def test_empty_sections_and_thread_local_storage(self):
        bare = '.text\n.globl _start\n_start:ret\n'
        for kind, flags, payload in [('progbits', 'adwT', '.quad 21'),
                                     ('nobits', 'adwT', '.space 8')]:
            obj = self.assemble('tls-' + kind, bare +
                                f'.section .mbind.tls,"{flags}",@{kind},3\n{payload}\n')
            self.pair([obj])
            self.pair([obj], ['-shared'])
            self.pair([obj], ['-r'], partial=True)
        obj = self.assemble('empty', self.entry() + self.data() +
                            '.section .mbind.empty,"adw",@progbits,7\n')
        self.pair([obj])
        self.pair([obj], ['-r'], partial=True)

    def test_partial_exclusion_does_not_exclude_the_other_contribution(self):
        objects = []
        for i, flags in enumerate(['adw', 'adwe']):
            body = '.text\n.globl _start\n_start:ret\n' if i == 0 else ''
            body += f'.section .mbind.x,"{flags}",@progbits,3\n.byte {i+1}\n'
            objects.append(self.assemble('exclude' + str(i), body))
        partial = self.pair(objects, ['-r'], partial=True)
        retained = self.root / 'excluded.o'
        partial.rename(retained)
        self.pair([retained])

    def test_initializer_array_node_headers(self):
        source = '.text\n.globl _start\n_start:ret\n'
        for kind in ['init_array', 'fini_array', 'preinit_array']:
            source += f'.section .mbind.{kind},"adw",@{kind},3\n.quad _start\n'
        obj = self.assemble('arrays', source)
        self.pair([obj])
        self.pair([obj], ['-r'], partial=True)

    def test_boundary_node_and_invalid_node(self):
        obj = self.assemble('boundary', '.text\n.globl _start\n_start:ret\n'
                            '.section .mbind.boundary,"adw",@progbits,4096\n.byte 1\n')
        self.pair([obj])
        data = bytearray(obj.read_bytes())
        sections, _, _ = image(obj)
        header_offset = struct.unpack_from('<Q', data, 40)[0]
        index = next(i for i, (_, row, _) in enumerate(sections) if row[2] & FLAG)
        struct.pack_into('<I', data, header_offset + index * 64 + 44, 4097)
        obj.write_bytes(data)
        reference = self.run_tool([ARGS.reference, obj, '-o', self.root / 'bad'])
        self.assertIn(b'invalid sh_info', reference.stderr)
        result = self.run_tool([ARGS.bald, obj, '-o', self.root / 'bad'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'invalid sh_info', result.stderr)
        self.assertNotIn(b'panicked', result.stderr)

    def test_incremental_node_changes_match_fresh_output(self):
        output = self.root / 'incremental-image'
        fresh = self.root / 'fresh-image'
        for node in [3, 5, 5, 1]:
            obj = self.assemble('incremental', self.entry() + self.data().replace(
                '@progbits,3', f'@progbits,{node}'))
            flags = [ARGS.bald, '--no-fork', '--threads=1', '--stats', '--incremental',
                     '--build-id=sha1', '-e', '_start', obj]
            for destination, cache in [(output, str(self.root / 'cache')), (fresh, '0')]:
                result = subprocess.run(list(map(str, [*flags, '-o', destination])),
                                        cwd=self.root, capture_output=True, timeout=60,
                                        env=dict(os.environ, BALD_CACHE=cache))
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(output.read_bytes(), fresh.read_bytes())
            self.assertEqual({row[7] for _, row, _ in image(output)[0] if row[2] & FLAG},
                             {0, node})
            self.assertEqual(subprocess.run([output], timeout=10).returncode, 42)

    def test_merge_strings_keep_node_identity_and_deduplicate(self):
        objects = []
        for i in range(20):
            source = '.text\n.globl _start\n_start: ret\n' if i == 0 else ''
            for node in [0, 3]:
                source += (f'.section .mbind.strings,"adMS",@progbits,1,{node}\n'
                           '.asciz "same payload"\n.asciz "same payload"\n')
            source += '.section .rodata.str1.1,"aMS",@progbits,1\n.asciz "same payload"\n'
            objects.append(self.assemble('merge' + str(i), source))
        output = self.pair(objects)
        sections = [row for _, row, _ in image(output)[0] if row[2] & FLAG]
        self.assertEqual(len(sections), 2)
        self.assertEqual([row[5] for row in sections], [13, 13])

    def test_comdat_partial_and_ordinary_same_name_stay_distinct(self):
        source = self.entry() + self.data()
        source += '.section .mbind.data,"aw",@progbits\n.byte 9\n'
        for group in ['a', 'b']:
            source += f'.section .mbind.group,"adGw",@progbits,{group},comdat,3\n.byte 7\n'
        obj = self.assemble('groups', source)
        self.pair([obj])
        self.pair([obj], ['-r'], partial=True)


if __name__ == '__main__':
    unittest.main()
