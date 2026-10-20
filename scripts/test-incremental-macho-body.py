#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute moved x86 bodies, relocated consumers and synthetic address holders."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script

BINARY = str(Path(sys.argv.pop(1)).resolve())
argv = sys.argv
sys.argv = [__file__, BINARY]
chains = load_script('test-incremental-macho-chains.py')
sys.argv = argv
audit = load_script('test-incremental-fallbacks.py')
TARGET = audit.Target('macho-x64', 'macho', '', 'x86_64')

class BodyTests(unittest.TestCase):
    def exercise(self, chained, addend=0, got=False, init=False, executable=False, prior_thunk=False, aliases=False, public=False, capture=False, skip_data=False, mixed=False):
        with tempfile.TemporaryDirectory(prefix='bald-macho-body-') as directory:
            d = Path(directory)
            (d/'scratch').mkdir()
            def run(args, fresh=False):
                p = subprocess.run(args, cwd=d, env=dict(os.environ, BALD_CACHE='0' if fresh else str(d/'cache'),
                                  RAYON_NUM_THREADS='1', DEBUGINFOD_URLS=''), capture_output=True, timeout=60)
                self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
                return p.stderr.decode(errors='replace')
            def compile_unit(name, source):
                (d/f'{name}.s').write_text(source)
                run(['clang', '-target', 'x86_64-apple-macos13', '-c', f'{name}.s', '-o', f'{name}.o'])
            code_section = '.section __TEXT,__mixed,regular,pure_instructions' if mixed else '.text'
            compile_unit('other', f'{code_section}\n.globl _padding\n_padding: .space 65536,0x90\n.globl _entry\n_entry: jmp _run\n.data\n.globl _callback\n_callback: .quad _run{addend:+}\n.subsections_via_symbols\n')
            if aliases:
                source = (d/'other.s').read_text() + '.data\n.globl _alias_callback\n_alias_callback: .quad _alias\n'
                compile_unit('other', source)
            compile_unit('tail', '.text\n.globl _tail\n_tail: ret\n.subsections_via_symbols\n')
            if executable:
                (d/'libSystem.tbd').write_text("--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n")
            flags = [BINARY, '--no-fork', '--threads=1', '--stats', '--incremental', '-arch', 'x86_64',
                     '-platform_version', 'macos', '13', '13', '-adhoc_codesign',
                     *(['-e', '_run', '-pagezero_size', '0', '-L.', '-lSystem'] if executable else ['-dylib', '-install_name', '/body.dylib']),
                     *(['-init', '_run'] if init else []), *([] if chained else ['-no_fixup_chains']), 'other.o', 'edit.o', 'tail.o']
            for step, nops in enumerate([0, 160, 400, 0, 230, 500, 0]):
                value = 11 + step
                opaque = not prior_thunk or step >= 2
                body = f'.rept {nops}\n nop\n.endr\n'
                if opaque:
                    inline_data = '.quad 0\n' if skip_data else ''
                    body += (f'call 9f\n{inline_data}9: popq %rax\nsubq ${nops+5}, %rax\n' if capture else
                             f'leaq _run{addend:+}(%rip), %rax\n')
                    body += 'cmpq _callback(%rip), %rax\njne 1f\n'
                if got:
                    body += 'leaq _run@GOTPCREL(%rip), %r11\nmovq (%r11), %r11\nleaq _run(%rip), %rax\ncmpq %rax, %r11\njne 1f\n'
                body += f'movl ${value}, %eax\nret\n1: movl $-1, %eax\nret\n'
                edit_section = '.section __TEXT,__mixed,regular' if mixed else '.text'
                compile_unit('edit', edit_section + '\n.globl _run\n' + ('' if public else '.private_extern _run\n') + ('.globl _alias\n.private_extern _alias\n_alias:\n' + ('nop\n' if step else '') if aliases else '') + '_run:\n' + body + '.subsections_via_symbols\n')
                log = run([*flags, '-o', 'out'])
                run([*flags, '-o', 'scratch/out'], True)
                if step: self.assertIn('patch-link:', log)
                for output in [d/'out', d/'scratch/out']:
                    image = bytearray(output.read_bytes())
                    chains.verify_signature(image)
                    syms = chains.symbols(image)
                    if opaque and not capture: self.assertEqual(image[chains.file_offset(image, syms['_run'])], 0x90 if nops else 0x48)
                    if public:
                        text = subprocess.check_output(['llvm-objdump', '--macho', '--exports-trie', str(output)]).decode()
                        address = next(int(line.split()[0], 16) for line in text.splitlines() if line.split()[-1:] == ['_run'])
                        self.assertEqual(address, syms['_run'])
                    if executable:
                        main = next(at for command, at in chains.commands(image) if command == 0x80000028)
                        self.assertEqual(chains.u64(image, main+8), syms['_run'])
                    if init:
                        if chained:
                            section = dict(chains.sections(image))['__init_offsets']
                            self.assertEqual(chains.u32(image, chains.u32(image, section+48)), syms['_run'])
                        else:
                            routine = next(at for command, at in chains.commands(image) if command == 0x1a)
                            self.assertEqual(chains.u64(image, routine+8), syms['_run'])
                    if chained:
                        pointers, _ = chains.decoded_chains(image)
                        self.assertEqual(pointers[syms['_callback']], ('rebase', syms['_run']+addend, None))
                        if aliases: self.assertEqual(pointers[syms['_alias_callback']], ('rebase', syms['_alias'], None))
                        for address, meaning in pointers.items():
                            self.assertEqual(meaning[0], 'rebase')
                            struct.pack_into('<Q', image, chains.file_offset(image, address), meaning[1])
                    else:
                        self.assertEqual(chains.u64(image, chains.file_offset(image, syms['_callback'])), syms['_run']+addend)
                        if aliases: self.assertEqual(chains.u64(image, chains.file_offset(image, syms['_alias_callback'])), syms['_alias'])
                    loaded = output.with_name('loaded')
                    loaded.write_bytes(image)
                    self.assertEqual(audit.native_run(loaded, TARGET, 'llvm-nm'), value)
                self.assertIn('null-link:', run([*flags, '-o', 'out']))

    def test_self_addresses_and_displacements(self):
        for chained in [False, True]:
            for addend in [0, 65536, -65536]:
                with self.subTest(chained=chained, addend=addend): self.exercise(chained, addend)
    def test_local_got(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, got=True)
    def test_local_call_pop_pc_capture(self):
        for chained in [False, True]:
            for prior_thunk in [False, True]:
                with self.subTest(chained=chained, prior_thunk=prior_thunk):
                    self.exercise(chained, prior_thunk=prior_thunk, capture=True)
    def test_call_over_inline_data(self):
        for chained in [False, True]:
            with self.subTest(chained=chained):
                self.exercise(chained, capture=True, skip_data=True)
    def test_pc_capture_in_merged_executable_section(self):
        for chained in [False, True]:
            with self.subTest(chained=chained):
                self.exercise(chained, capture=True, mixed=True)
    def test_initializer(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, init=True)
    def test_entry_point(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, executable=True)
    def test_separating_aliases(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, aliases=True, got=True)
    def test_public_thunk(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, prior_thunk=True, public=True)
    def test_retired_thunk(self):
        for chained in [False, True]:
            with self.subTest(chained=chained): self.exercise(chained, prior_thunk=True)

if __name__ == '__main__': unittest.main()
