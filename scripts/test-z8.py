#!/usr/bin/env -S uv run --managed-python --script
"""Z8 script arithmetic, assignment depth, relocation and resource regressions."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')



class Z8(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        directory = tempfile.TemporaryDirectory(prefix='bald-z8-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        self.obj('input', '.text\n.globl _start\n_start: ret\n'
                 '.data\n.globl datum\ndatum: .quad 1\n'
                 '.section .note.GNU-stack,"",@progbits\n')

    def run_tool(self, args, success=True, timeout=30):
        if Path(args[0]).parent == self.root:
            args = [args[0], '--no-fork', '--threads=1', *args[1:]]
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=timeout)
        self.assertNotIn('panicked', result.stderr, result.stderr)
        self.assertNotIn('stack overflow', result.stderr, result.stderr)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}:\n{result.stderr}')
        return result

    def obj(self, name, source):
        (self.root / f'{name}.s').write_text(source)
        self.run_tool(['clang', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def script(self, text):
        (self.root / 'script.ld').write_text(text)

    def link(self, linker, *args, success=True, timeout=30):
        return self.run_tool([linker, '-T', 'script.ld', 'input.o', '-o', 'out', *args],
                             success=success, timeout=timeout)

    def read(self, *args):
        return self.run_tool(['readelf', *args, 'out']).stdout

    def symbol(self, name):
        return int(re.search(rf'(?m)\s[0-9]+:\s+([0-9a-f]+).*\b{name}$',
                             self.read('-sW'))[1], 16)

    def reference_relative(self, linker, *objects):
        source = (self.root / 'script.ld').read_text()
        try:
            # The reference solvers have bounded forward-assignment passes.
            # These graphs are acyclic: put each dependency before its user.
            assignments = re.findall(r'\ba([0-9]+)\s*=([^;]*);', source)
            ordered = sorted(assignments, key=lambda item: int(item[0]), reverse=True)
            rest = re.sub(r'\ba[0-9]+\s*=[^;]*;', '', source)
            self.script(' '.join(f'a{index} = {expr};' for index, expr in ordered) + rest)
            self.link(linker, '-pie', *objects)
            return 'RELATIVE' in self.read('-rW')
        finally:
            self.script(source)

    def test_1_arbitrary_data_segment_pages(self):
        for maxpage, common in [(3, 3), (24, 12), (6000, 4096), (4096, 4096)]:
            for dot in [0x10003, 0x10013]:
                for relro in [False, True]:
                    tail = '. = DATA_SEGMENT_RELRO_END(0,.); . = DATA_SEGMENT_END(.);' if relro else ''
                    self.script(f'SECTIONS {{ . = {dot}; . = DATA_SEGMENT_ALIGN({maxpage},{common}); '
                                'value = .; .text : { *(.text) } .data : { *(.data) } ' + tail + ' }')
                    for reference, candidate in [(GNU, 'bald'), (LLD, 'ld.lld')]:
                        flags = [] if relro else ['-z', 'norelro']
                        self.link(reference, *flags)
                        expected = self.symbol('value')
                        self.link(self.root / candidate, *flags)
                        self.assertEqual(self.symbol('value'), expected,
                                         (maxpage, common, dot, candidate, relro))

    def test_2_backward_counter_is_diagnostic(self):
        for body in ['*(.text) . = . - 2;', 'BYTE(1); . = 0;']:
            self.script('SECTIONS { .text 0x10000 : { ' + body + ' } .data : { *(.data) } }')
            for reference, name in [(GNU, 'bald'), (LLD, 'ld.lld')]:
                expected = self.link(reference, success=False)
                actual = self.link(self.root / name, success=False)
                self.assertEqual(actual.returncode == 0, expected.returncode == 0, name)
                if expected.returncode:
                    self.assertRegex(actual.stderr, 'backwards|backward')
                else:
                    self.assertEqual(self.symbol('_start'), 0x10000)

    def test_3_high_noload(self):
        self.script('SECTIONS { .text 0x400000 : { *(.text) } '
                    '.bss 0xfffffffffffffff0 (NOLOAD) : { . += 8; } /DISCARD/ : { *(.data) } }')
        for linker in [GNU, LLD, self.root / 'bald', self.root / 'ld.lld']:
            self.link(linker)
            self.assertRegex(self.read('-SW'), r'\.bss\s+NOBITS\s+fffffffffffffff0\s+\w+\s+000008')
            self.assertRegex(self.read('-lW'), r'LOAD\s+\w+\s+0xfffffffffffffff0\s+0xfffffffffffffff0\s+0x000000\s+0x000008')

    def test_4_high_phdr(self):
        for address in [0xfffffffffffffff0, 0xffffffffffffe000]:
            self.script(f'PHDRS {{ text PT_LOAD; }} SECTIONS {{ .text {address:#x} : '
                        '{ *(.text) } :text /DISCARD/ : { *(.data) } }')
            for linker in [GNU, LLD, self.root / 'bald', self.root / 'ld.lld']:
                self.link(linker)
                self.assertRegex(self.read('-lW'), rf'LOAD\s+\w+\s+0x{address:016x}\s+0x{address:016x}\s+0x000001\s+0x000001')

    def test_5_lld_output_alignment(self):
        for alignment in [3, 24, 0xffffffffffffffff]:
            self.script(f'SECTIONS {{ .text 0x10000 : ALIGN({alignment}) {{ *(.text) }} '
                        '.data : { *(.data) } }')
            for linker in [LLD, self.root / 'ld.lld']:
                p = self.link(linker, success=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertRegex(p.stderr, 'power of (2|two)')
        self.script('SECTIONS { .text 0x10000 : ALIGN(3) { *(.text) } .data : { *(.data) } }')
        self.link(self.root / 'bald')

    def test_6_image_base_overflow(self):
        for linker in [self.root / 'bald', self.root / 'ld.lld']:
            for option in ['--image-base=0xfffffffffffffff0', '-Ttext-segment=0xfffffffffffffff0']:
                p = self.run_tool([linker, 'input.o', '-o', 'out', option], success=False)
                self.assertNotEqual(p.returncode, 0)
                message = 'not supported.*--image-base' if linker.name == 'ld.lld' and option.startswith('-T') else 'overflow|address space|image base'
                self.assertRegex(p.stderr, message)

    def test_7_forward_assignment_chain(self):
        # Exercise fixed and section-relative seeds under each frontend policy.
        self.obj('ptr', '.data\n.globl ptr\nptr: .quad a0\n')
        count = 2000
        for seed in ['0', '_start']:
            chain = [f'a{i} = a{i+1};' for i in range(count)] + [f'a{count} = {seed};']
            if seed == '_start':
                chain.reverse()
            self.script(''.join(chain) + ' SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }')
            for reference, name in [(GNU, 'bald'), (LLD, 'ld.lld')]:
                relative = self.reference_relative(reference, 'ptr.o')
                linker = self.root / name
                self.link(linker, '-pie', 'ptr.o')
                expected = 0 if seed == '0' else self.symbol('_start')
                self.assertEqual(self.symbol('a0'), expected)
                self.assertEqual('RELATIVE' in self.read('-rW'), relative, (name, relative))
        # Nonzero arithmetic chains must settle too, rather than trading a
        # stack overflow for the layout solver's eight-pass diagnostic.
        for seed in ['7', '_start']:
            self.script(''.join(f'a{i} = a{i+1} + 1;' for i in range(count))
                        + f'a{count} = {seed}; SECTIONS {{ .text 0x10000 : {{ *(.text) }} .data : {{ *(.data) }} }}')
            for reference, name in [(GNU, 'bald'), (LLD, 'ld.lld')]:
                relative = self.reference_relative(reference, 'ptr.o')
                linker = self.root / name
                self.link(linker, '-pie', 'ptr.o')
                expected = 7 if seed == '7' else self.symbol('_start')
                self.assertEqual(self.symbol('a0'), count + expected)
                self.assertEqual('RELATIVE' in self.read('-rW'), relative, (name, relative))
        definitions = [f'--defsym=a{i}=a{i+1}+1' for i in range(count)] + [f'--defsym=a{count}=7']
        self.run_tool([self.root / 'bald', 'input.o', '-o', 'out', *definitions])
        self.assertEqual(self.symbol('a0'), count + 7)

    def test_branching_assignment_probes(self):
        # Shared descendants must stay linear and preserve movability even when
        # the absolute and section-relative seeds have the same numeric value.
        self.obj('ptr', '.data\n.globl ptr\nptr: .quad a0\n')
        for count in [32, 256, 2048]:
            for seed in ['0x10000', '_start']:
                graph = ''.join(f'a{i} = a{i+1} + (a{i+1} - a{i+1});' for i in range(count))
                self.script(graph + f'a{count} = {seed}; '
                            'PROVIDE(unused = missing / 0); '
                            'chosen = 1 ? a0 : missing; '
                            'SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }')
                for reference, name in [(GNU, 'bald'), (LLD, 'ld.lld')]:
                    relative = self.reference_relative(reference, 'ptr.o')
                    self.link(self.root / name, '-pie', 'ptr.o', timeout=15)
                    self.assertEqual(self.symbol('a0'), 0x10000)
                    self.assertEqual(self.symbol('chosen'), 0x10000)
                    self.assertEqual('RELATIVE' in self.read('-rW'), relative, (name, relative))
        self.script('a0 = a1; a1 = a0; SECTIONS { .text : { *(.text) } }')
        for linker in [GNU, LLD, self.root / 'bald', self.root / 'ld.lld']:
            failed = self.link(linker, 'ptr.o', success=False, timeout=15)
            # Both references accept this converged zero-valued cycle. Check
            # bounded termination rather than inventing a rejection policy.
            if failed.returncode == 0:
                self.assertEqual(self.symbol('a0'), 0)

    def test_partial_seed_changes_provenance_without_changing_value(self):
        self.obj('ptr', '.data\n.globl ptr\nptr: .quad a0\n')
        graph = ''.join(f'a{i} = a{i+1} + (a{i+1} - a{i+1});' for i in range(64))
        self.script(graph + 'a64 = seed; SECTIONS { .seedtext 0x10000 : { *(.seedtext) } '
                    '.text 0x20000 : { *(.text) } .data 0x21000 : { *(.data) } }')
        for reference, name in [(GNU, 'bald'), (LLD, 'ld.lld')]:
            linker = self.root / name
            for movable in [False, True, False]:
                self.obj('seed', '.globl seed\n' +
                         ('.section .seedtext,"ax",@progbits\nseed: ret\n' if movable
                          else '.set seed,0x10000\n'))
                self.run_tool([linker, '-r', 'seed.o', '-o', 'partial.o'])
                relative = self.reference_relative(reference, 'partial.o', 'ptr.o')
                self.env['BALD_CACHE'] = str(self.root / (linker.name + '-graph-cache'))
                self.link(linker, '-pie', '--incremental', 'partial.o', 'ptr.o')
                warm = (self.root / 'out').read_bytes()
                self.assertEqual(self.symbol('a0'), 0x10000)
                self.assertEqual('RELATIVE' in self.read('-rW'), relative, (name, relative))
                self.env['BALD_CACHE'] = '0'
                self.link(linker, '-pie', '--incremental', 'partial.o', 'ptr.o')
                self.assertEqual(warm, (self.root / 'out').read_bytes())

    def test_8_discard_dynamic_keeps_symbolic_relocations(self):
        self.obj('pointer', '.data\n.globl foo,ptr\nfoo: .quad 42\nptr: .quad foo\n')
        self.script('SECTIONS { .data : { *(.data) } /DISCARD/ : { *(.dynamic) } }')
        for linker in [self.root / 'bald', self.root / 'ld.lld']:
            self.run_tool([linker, '-shared', '-T', 'script.ld', 'pointer.o', '-o', 'out'])
            relocations = self.read('-rW')
            self.assertNotIn('RELATIVE', relocations)
            self.assertIn('R_X86_64_64', relocations)
            self.run_tool(['llvm-objcopy', '--dump-section', '.data=words', 'out'])
            words = (self.root / 'words').read_bytes()
            # RELA's addend is in the relocation, not the unused pointer bytes.
            self.assertIn(' foo + 0', relocations)
            self.assertIn(f'{self.symbol("ptr"):016x}', relocations)
            self.assertEqual(struct.unpack_from('<Q', words, 0)[0], 42)

    def test_9_many_data_sections(self):
        self.script('SECTIONS { . = 0x10000; .text : { *(.text) } '
                    + ''.join(f'.s{i} : {{ QUAD({i}); }} ' for i in range(1000))
                    + '.data : { *(.data) } .after : { QUAD(1); } }')
        for linker in [self.root / 'bald', self.root / 'ld.lld']:
            self.link(linker, timeout=10)
            sections = self.read('-SW')
            self.assertRegex(sections, r'\.s999\s+PROGBITS')
            def flags(name):
                row = next(line.split() for line in sections.splitlines() if name in line.split())
                at = row.index(name)
                return row[at + 6]
            self.assertEqual(flags('.s999'), 'A')
            self.assertEqual(flags('.after'), 'WA' if linker.name == 'ld.lld' else 'A')

    def test_10_huge_thread_count(self):
        for count in [1000000, 2**64 - 1]:
            for linker in [self.root / 'bald', self.root / 'ld.lld']:
                p = self.run_tool([linker, f'--threads={count}', 'input.o', '-o', 'out'],
                                  success=False, timeout=10)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn('--threads', p.stderr)

    def test_11_em_none_relocations(self):
        self.obj('none', '.data\n.quad datum\n')
        data = bytearray((self.root / 'none.o').read_bytes())
        struct.pack_into('<H', data, 18, 0)  # EM_NONE, with a real relocation table.
        (self.root / 'none.o').write_bytes(data)
        for linker in [LLD, self.root / 'bald', self.root / 'ld.lld']:
            p = self.run_tool([linker, '--emit-relocs', 'input.o', 'none.o', '-o', 'out'], success=False)
            self.assertNotEqual(p.returncode, 0)
        # Architecture-neutral data with no relocations remains accepted.
        self.obj('none', '.data\n.quad 123\n')
        data = bytearray((self.root / 'none.o').read_bytes())
        struct.pack_into('<H', data, 18, 0)
        (self.root / 'none.o').write_bytes(data)
        self.run_tool([self.root / 'bald', '--emit-relocs', 'input.o', 'none.o', '-o', 'out'])


if __name__ == '__main__':
    unittest.main()
