#!/usr/bin/env python3
"""Independent option/excluded-section witnesses for the final41 campaign."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld

p = argparse.ArgumentParser(add_help=False)
p.add_argument('--binaries', type=Path, required=True)
p.add_argument('--frontend', choices=['native', 'universal'], required=True)
p.add_argument('--reference-only', action='store_true')
options, rest = p.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ELF_BINARY = options.binaries.resolve() / ('bald-elf' if options.frontend == 'native' else 'bald')
PE_BINARY = options.binaries.resolve() / ('bald-pe' if options.frontend == 'native' else 'bald')


class Root(Audit):
    binary = ELF_BINARY

    def setUp(self):
        super().setUp()
        self.environment = {}
        (self.root / "ld").symlink_to(self.binary)

    def tool(self, args, cache=False, cwd=None):
        if str(args[0]) == str(self.root / "bald"):
            args = [self.root / "ld", *args[1:]]
        env = dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else 'off', DEBUGINFOD_URLS='')
        for name in ['LINK', '_LINK_']:
            env.pop(name, None)
        env.update(self.environment)
        return subprocess.run(list(map(str, args)), cwd=cwd or self.root, env=env,
                              capture_output=True, timeout=120)

    def linked(self, flavor, objects, flags=(), **kwargs):
        result, image = self.link(flavor, objects, flags, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def test_F1238_excluded_global_references_and_live_provider_controls(self):
        text = '.text\n.globl _start\n_start:ret\n.data\n.globl pointer\npointer:.quad hidden\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n'
        obj = self.obj('excluded', text)
        for flavor in ['bald', 'ld.lld']:
            for flags in [[], ['-pie']]:
                reference, _ = self.link(flavor, [obj], flags, reference=True)
                self.assertNotEqual(reference.returncode, 0)
                if not options.reference_only:
                    result, _ = self.link(flavor, [obj], flags)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'discarded', result.stderr)
                    self.assertIn(b'hidden', result.stderr)
            partial = self.linked(flavor, [obj], ['-r'], reference=options.reference_only)
            self.assertNotEqual(Elf(partial).symbols()['hidden'][4], 0)
            if flavor == 'ld.lld':
                for reference in ([True] if options.reference_only else [True, False]):
                    shared = self.linked(flavor, [obj], ['-shared'], reference=reference)
                    symbol = Elf(shared).symbols(True)['hidden']
                    self.assertEqual((symbol[3], symbol[4]), (1, 0))
            elif not options.reference_only:
                result, _ = self.link(flavor, [obj], ['-shared'])
                # Existing F256 intentionally diagnoses this GNU shared case.
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'discarded', result.stderr)
        unused = self.obj('unused', text.replace('pointer:.quad hidden', 'pointer:.quad 7'))
        provider = self.obj('provider', '.data\n.globl hidden\nhidden:.quad 23\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in ([True] if options.reference_only else [True, False]):
                self.linked(flavor, [unused], reference=reference)
                for objects in ([[obj, provider], [provider, obj]] if flavor == 'bald' else [[provider, obj]]):
                    parsed = Elf(self.linked(flavor, objects, reference=reference))
                    symbol = parsed.symbols()['hidden']
                    self.assertNotEqual(symbol[4], 0)
                    self.assertEqual(parsed.bytes_at(symbol[0], 8), (23).to_bytes(8, 'little'))
            if flavor == 'ld.lld':
                result, _ = self.link(flavor, [obj, provider], reference=options.reference_only)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'discarded', result.stderr)
            if not options.reference_only:
                image, _ = self.compare(flavor, [unused])
                self.assertTrue(image.exists())
                self.compare(flavor, [unused])
                self.assertIn('bald: null-link:', self.routes[-1]['stderr'])
                self.compare(flavor, [obj], success=False)

    def test_F1243_first_separator_and_reproduce_escaped_equals(self):
        obj = self.obj('chosen=object', '.globl _start\n_start:ret\n')
        for flavor in ['bald', 'ld.lld']:
            flags = ['--remap-inputs=logical.o=' + obj.name]
            result, image = self.link(flavor, ['logical.o'], flags, reference=True)
            if flavor == 'bald':
                self.assertEqual(result.returncode, 0, result.stderr.decode())
            else:
                self.assertNotEqual(result.returncode, 0)
            if not options.reference_only:
                result, image = self.link(flavor, ['logical.o'], flags)
                self.assertEqual(result.returncode == 0, flavor == 'bald', result.stderr.decode())
            if flavor == 'bald':
                rules = self.root / 'remaps.txt'
                rules.write_text('logical.o=' + obj.name + '\n')
                if not options.reference_only:
                    # GNU's file-rule parser has different separator semantics.
                    plain = self.obj('chosenplain', '.globl _start\n_start:ret\n')
                    rules.write_text('logical.o=' + plain.name + '\n')
                    self.linked(flavor, ['logical.o'], ['--remap-inputs-file', rules])
        if options.reference_only:
            return
        for flavor in ['bald', 'ld.lld']:
            for index, name in enumerate(['a=b.bin', 'glob[*?]=é.bin', 'back\\slash=part.bin']):
                payload = b'firmware\x00' + bytes([index, 255])
                (self.root / name).write_bytes(payload)
                archive = self.root / f'repro-{flavor}-{index}.tar'
                image = self.linked(flavor, [name], ['-r', '-m', 'elf_x86_64', '-b', 'binary', '--reproduce=' + str(archive)])
                self.assertEqual(Elf(image).section_bytes(Elf(image).sections['.data']), payload)
                destination = self.root / f'extracted-{flavor}-{index}'
                destination.mkdir()
                with tarfile.open(archive) as stream:
                    stream.extractall(destination, filter='data')
                response = next(destination.rglob('response.txt'))
                self.assertIn('\\=', response.read_text())
                result = self.tool([self.root / flavor, '--no-fork', '--threads=1', '@response.txt'], cwd=response.parent)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                outputs = [p for p in response.parent.rglob('*') if p.is_file() and p.read_bytes()[:4] == b'\x7fELF']
                self.assertTrue(any('.data' in Elf(p).sections and Elf(p).section_bytes(Elf(p).sections['.data']) == payload for p in outputs))

    def test_F1244_response_modes_and_retained_response_edits(self):
        obj = self.obj('entry with spaces', '.globl entry\nentry:ret\n')
        response = self.root / 'inputs.rsp'
        response.write_text('"' + obj.name + '"\n')
        for mode in ['posix', 'windows']:
            for flags in [['--rsp-quoting=' + mode], ['--rsp-quoting', mode]]:
                for reference in ([True] if options.reference_only else [True, False]):
                    image = self.linked('ld.lld', ['@' + str(response)], [*flags, '-e', 'entry'], reference=reference)
                    self.assertEqual(Elf(image).entry, Elf(image).symbols()['entry'][0])
                for reference in ([True] if options.reference_only else [True, False]):
                    rejected, _ = self.link('bald', ['@' + str(response)], flags, reference=reference)
                    self.assertNotEqual(rejected.returncode, 0)
        if not options.reference_only:
            flags = ['--rsp-quoting', 'windows', '-e', 'entry']
            self.compare('ld.lld', ['@' + str(response)], flags)
            self.compare('ld.lld', ['@' + str(response)], flags)
            self.assertIn('bald: null-link:', self.routes[-1]['stderr'])
            other = self.obj('changed input', '.globl entry\nentry:ret\n.data\n.long 42\n')
            response.write_text('"' + other.name + '"\n')
            self.compare('ld.lld', ['@' + str(response)], flags)
            self.compare('ld.lld', ['@' + str(response)], flags)
            self.assertIn('bald: null-link:', self.routes[-1]['stderr'])


class Environment(Root):
    binary = PE_BINARY
    # Avoid inheriting the ELF tests under the PE native-only executable.
    test_F1238_excluded_global_references_and_live_provider_controls = None
    test_F1243_first_separator_and_reproduce_escaped_equals = None
    test_F1244_response_modes_and_retained_response_edits = None

    def test_F1275_LINK_environment_precedes_command_line(self):
        obj = self.obj('pe-entry', '.globl mainCRTStartup\nmainCRTStartup:ret\n', target='x86_64-pc-windows-msvc')
        def reserve(path):
            data = path.read_bytes()
            optional = struct.unpack_from('<I', data, 60)[0] + 24
            return struct.unpack_from('<Q', data, optional + 72)[0]
        for environment, flags, expected in [
            ({'_LINK_': '/stack:0x300000'}, ['/stack:0x500000'], 0x500000),
            ({'_LINK_': '/stack:0x600000', 'LINK': '/stack:0x300000'}, [], 0x300000),
            ({'_LINK_': '/stack:0x600000', 'LINK': '/stack:0x300000'}, ['/stack:0x500000'], 0x500000),
        ]:
            self.environment = environment
            base = ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0', *flags]
            for reference in ([True] if options.reference_only else [True, False]):
                image = self.linked('lld-link', [obj], base, reference=reference)
                self.assertEqual(reserve(image), expected)
            if not options.reference_only:
                self.compare('lld-link', [obj], base)
                self.compare('lld-link', [obj], base)
                self.assertIn('bald: null-link:', self.routes[-1]['stderr'])


if __name__ == '__main__':
    unittest.main()
