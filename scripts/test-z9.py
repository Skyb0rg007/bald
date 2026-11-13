#!/usr/bin/env -S uv run --managed-python --script
"""Z9 ELF incremental debug and dependency-report regressions."""
import os
import zlib
from pathlib import Path
import platform
import re
import struct
import sys
import unittest

from script_support import load_script

base = load_script('test-cataloged-options.py', 'z9_support')


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires the x86-64 Linux ELF toolchain')
class Z9(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    read = base.CatalogedOptions.read

    def dump(self, section):
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out', 'inspection.elf'])
        return (self.root / 'section.bin').read_bytes()

    def test_z9_1_icf_fold_changes_invalidate_debug_chunks(self):
        # The earlier input is the ICF leader, but sorting places the other
        # function first when they differ. Its address stays fixed across folds.
        self.obj('follower', '.section .text.a,"ax",@progbits\n'
                 '.globl follower\n.type follower,@function\nfollower: .Lfollower: ret\n'
                 '.section .debug_ranges,"",@progbits\n.quad .Lfollower,.Lfollower+1\n'
                 '.section .debug_line,"",@progbits\n.quad .Lfollower,.Lfollower+1\n')
        self.obj('external', '.section .debug_ranges,"",@progbits\n'
                 '.quad follower,follower+1\n')
        (self.root / 'sort.ld').write_text('SECTIONS { . = 0x400000; '
            '.text : { *(SORT_BY_NAME(.text.*)) } '
            '.debug_ranges 0 : { *(.debug_ranges) } }')
        self.env['BALD_CACHE'] = str(self.root / 'icf-cache')
        args = [self.root / 'ld.lld', '--incremental', '--icf=all', '--stats',
                '-e', 'leader', '--defsym=unused=7', '-T', 'sort.ld', 'leader.o', 'follower.o', 'external.o']
        for step, instruction in enumerate(['nop', 'ret', 'nop', 'ret']):
            self.obj('leader', '.section .text.z,"ax",@progbits\n'
                     f'.globl leader\n.type leader,@function\nleader: {instruction}\n')
            # Prepending command-line assignments shifts the script's command
            # indexes without moving the sorted runtime target.
            current = args
            route = self.run_tool([*current, '-o', 'out']).stderr
            if step:
                # Full links recompute ICF: the candidate store was slower
                # than folding afresh. Unchanged links still reuse the image.
                self.assertIn('icf:', route)
            if path := os.environ.get('BALD_AUDIT_TRACE'):
                with open(path, 'a') as trace:
                    trace.write(f'ICF edit {step}, instruction={instruction}:\n{route}\n')
            expected = (0x400000, 0x400001) if instruction == 'nop' else (1, 1)
            self.assertEqual(struct.unpack('<4Q', self.dump('.debug_ranges')), expected * 2)
            self.assertEqual(struct.unpack('<2Q', self.dump('.debug_line')),
                             (0x400000, 0x400001))
            reference = [base.LLD, *(arg for arg in current[1:]
                                     if arg not in ['--incremental', '--stats'])]
            self.run_tool([*reference, '-o', 'reference'])
            for image in ['out', 'reference']:
                self.run_tool(['llvm-objcopy', '--dump-section', f'.text={image}.text',
                               image, f'{image}.inspection'])
                # Retained images may reserve trap-filled room between these
                # one-byte functions. Compare their actual instruction bytes.
                self.assertEqual((self.root / f'{image}.text').read_bytes().replace(b'\xcc', b''),
                                 b'\xc3' if instruction == 'ret' else b'\xc3\x90')
            image = (self.root / 'out').read_bytes()
            self.assertIn('null-link', self.run_tool([*current, '-o', 'out']).stderr)
            self.assertEqual((self.root / 'out').read_bytes(), image)
            warm = (self.dump('.debug_ranges'), self.dump('.debug_line'))
            self.env['BALD_CACHE'] = '0'
            self.run_tool([*current, '-o', 'fresh'])
            self.run_tool(['llvm-objcopy', '--dump-section',
                           '.debug_ranges=fresh-ranges', '--dump-section',
                           '.debug_line=fresh-line', 'fresh'])
            self.assertEqual(warm, ((self.root / 'fresh-ranges').read_bytes(),
                                    (self.root / 'fresh-line').read_bytes()))
            self.env['BALD_CACHE'] = str(self.root / 'icf-cache')

    def test_z9_2_absent_debug_indexes_shrink_reused_outputs(self):
        self.obj('large', '.data\n.space 262144\n')
        for cache in ['0', str(self.root / 'cache')]:
            self.env['BALD_CACHE'] = cache
            for flags in [['--gdb-index', '--debug-names'], ['--gdb-index'],
                          ['--debug-names']]:
                with self.subTest(cache=cache, flags=flags):
                    self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', 'large.o'])
                    large_size = (self.root / 'out').stat().st_size
                    args = [self.root / 'bald', *flags, 'entry.o']
                    self.run_tool([*args, '-o', 'out'])
                    reused = (self.root / 'out').read_bytes()
                    self.run_tool([*args, '-o', 'fresh'])
                    fresh = (self.root / 'fresh').read_bytes()
                    self.assertLess(len(fresh), large_size)
                    self.assertEqual(len(reused), len(fresh), 'old output tail survived')
                    self.assertEqual(reused, fresh)
                    self.run_tool([*args, '-o', 'out'])
                    self.assertEqual((self.root / 'out').read_bytes(), fresh)

    def test_index_payload_transitions_match_fresh_images(self):
        source = self.root / 'unit.c'
        source.write_text('int indexed(int x) { return x + 42; }')
        (self.root / 'index-layout.ld').write_text('SECTIONS { .text 0x400000 : { *(.text) } '
            '.debug_info 0 : { *(.debug_info) } .data 0x402000 : { *(.data) } }')
        self.run_tool(['clang', '-g', '-gdwarf-4', '-ggnu-pubnames', '-c', 'unit.c', '-o', 'debug.o'])
        self.obj('plain', '.text\n.globl indexed\nindexed: ret\n')
        for flags in [['--gdb-index'], ['--debug-names'], ['--gdb-index', '--debug-names'],
                      ['--gdb-index', '--compress-debug-sections=zlib'],
                      ['--gdb-index', '--debug-names', '--separate-debug-file=out.debug']]:
            self.env['BALD_CACHE'] = str(self.root / 'index-cache')
            for obj in ['debug.o', 'plain.o', 'debug.o', 'plain.o']:
                args = [self.root / 'bald', '--threads=1', '--stats', '--build-id=sha1',
                        *flags, '-T', 'index-layout.ld', 'entry.o', obj]
                self.run_tool([*args, '-o', 'out'])
                warm = (self.root / 'out').read_bytes()
                split = '--separate-debug-file=out.debug' in flags
                debug = (self.root / 'out.debug').read_bytes() if split else None
                if split:
                    link = self.dump('.gnu_debuglink')
                    self.assertEqual(struct.unpack_from('<I', link, len(link)-4)[0], zlib.crc32(debug))
                self.env['BALD_CACHE'] = '0'
                self.run_tool([*args, '-o', 'fresh'])
                self.assertEqual(warm, (self.root / 'fresh').read_bytes(), (flags, obj))
                if split:
                    self.assertEqual(debug, (self.root / 'out.debug').read_bytes())
                self.env['BALD_CACHE'] = str(self.root / 'index-cache')
                self.assertIn('Build ID:', self.read('-n'))
                self.assertEqual(struct.unpack('<Q', self.dump('.data'))[0], 1)
                # Independently validate every file-backed section extent.
                shoff = struct.unpack_from('<Q', warm, 40)[0]
                entsize, count = struct.unpack_from('<HH', warm, 58)
                for i in range(count):
                    at = shoff + i * entsize
                    kind = struct.unpack_from('<I', warm, at + 4)[0]
                    off, size = struct.unpack_from('<QQ', warm, at + 24)
                    if kind != 8:
                        self.assertLessEqual(off + size, len(warm))

    def test_z9_3_dependency_order_is_independent_of_loader_scheduling(self):
        self.obj('zeta', '.data\n.space 1048576\n')
        self.obj('alpha', '.data\n.quad 7\n')
        self.obj('z-script', '.data\n.quad 8\n')
        self.obj('a-script', '.data\n.quad 9\n')
        self.run_tool(['llvm-ar', 'rcs', 'libempty.a'])
        (self.root / 'inputs.ld').write_text('INPUT(z-script.o a-script.o)')
        inputs = ['zeta.o', '-L.', '-lempty', '--start-group', 'entry.o', 'alpha.o',
                  '--end-group', 'inputs.ld', 'zeta.o']
        expected = ['zeta.o', 'libempty.a', 'entry.o', 'alpha.o', 'inputs.ld',
                    'z-script.o', 'a-script.o']

        def listed():
            return [str(Path(path)) for path in re.findall(
                r'(?m)^(.+):$', (self.root / 'deps').read_text())]

        self.run_tool([base.LLD, '-o', 'reference', '--dependency-file=deps', *inputs])
        self.assertEqual(listed(), expected)
        for cache in ['0', str(self.root / 'dependency-cache')]:
            self.env['BALD_CACHE'] = cache
            for threads in [4, 1, 4, 4]:
                args = [self.root / 'ld.lld', '-o', 'out', f'--threads={threads}',
                        '--stats', '--dependency-file=deps', *inputs]
                self.run_tool(args)
                self.assertEqual(listed(), expected)
                before = (self.root / 'deps').read_bytes()
                result = self.run_tool(args)
                if cache != '0':
                    self.assertIn('null-link', result.stderr)
                self.assertEqual((self.root / 'deps').read_bytes(), before)

    def test_z9_3_patch_keeps_full_link_dependency_order(self):
        self.obj('zeta', '.data\n.quad 1\n')
        self.obj('alpha', '.text\n.globl alpha\nalpha: mov $7,%eax\nret\n')
        self.env['BALD_CACHE'] = str(self.root / 'patch-cache')
        args = [self.root / 'bald', '-o', 'out', '--threads=4', '--stats',
                '--dependency-file=deps', 'zeta.o', 'entry.o', 'alpha.o']
        self.run_tool(args)
        before = (self.root / 'deps').read_bytes()
        self.assertIn('null-link', self.run_tool(args).stderr)
        self.assertEqual((self.root / 'deps').read_bytes(), before)
        path = self.root / 'alpha.o'
        data = bytearray(path.read_bytes())
        at = data.index(bytes([0xb8, 7, 0, 0, 0]))
        data[at + 1] = 9
        path.write_bytes(data)
        self.assertIn('patch-link', self.run_tool(args).stderr)
        self.assertEqual((self.root / 'deps').read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
