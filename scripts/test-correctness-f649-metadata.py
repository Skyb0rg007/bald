#!/usr/bin/env python3
"""F649: AArch64 PAuth notes/build attributes remain one checked ABI contract.

Requires a clang with AArch64 .aeabi_subsection assembly support (LLVM 23).
An extracted SDK may require its lib directories in LD_LIBRARY_PATH.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()


def core(path):
    image = elf(path)
    section = image['sections'].get('.note.gnu.property')
    if section is None:
        return None
    _, data = section
    order = image['endian']
    _, size, kind = struct.unpack_from(order + 'III', data)
    assert kind == 5 and data[12:16] == b'GNU\0'
    at, end = 16, 16 + size
    while at < end:
        kind, size = struct.unpack_from(order + 'II', data, at)
        if kind == 0xc0000001:
            assert size == 16
            return struct.unpack_from(order + 'QQ', data, at + 8)
        at += 8 + (size + 7) // 8 * 8
    return None


class PAuthMetadata(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-pauth-metadata-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / 'ld.lld'
        self.binary.symlink_to(ARGS.bald)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        self.assertNotIn(b'panicked at', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        return result

    def obj(self, name, marker, schema=1, big=False, function=None):
        function = function or name
        source = f'.text\n.globl {function}\n{function}: ret\n'
        if marker in ('note', 'both'):
            source += ('.section .note.gnu.property,"a",@note\n.p2align 3\n'
                       '.word 4,24,5\n.asciz "GNU"\n.word 0xc0000001,16\n'
                       f'.quad 0x10000002,{schema}\n')
        if marker in ('attr', 'both'):
            source += ('.aeabi_subsection aeabi_pauthabi, required, uleb128\n'
                       f'.aeabi_attribute 1, 0x10000002\n.aeabi_attribute 2, {schema}\n')
        path = self.root / f'{name}.s'
        path.write_text(source)
        output = path.with_suffix('.o')
        result = self.run_tool([ARGS.clang, '--target=aarch64_be-linux-gnu' if big else
                                '--target=aarch64-linux-gnu', '-c', path, '-o', output])
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def link(self, objects, flags=(), reference=False):
        output = self.root / ('reference' if reference else 'own')
        output.unlink(missing_ok=True)
        command = [reference_lld('ld.lld') if reference else self.binary]
        if not reference:
            command += ['--no-fork', '--threads=1']
        result = self.run_tool([*command, *objects, *flags, '-o', output])
        return result, output

    def test_note_and_required_attributes_emit_the_same_core_info(self):
        for big in [False, True]:
            for marker in ['note', 'attr', 'both']:
                obj = self.obj('_start', marker, big=big)
                for flags in [[], ['-pie'], ['-shared'], ['-r']]:
                    for reference in [True, False]:
                        with self.subTest(big=big, marker=marker, flags=flags, reference=reference):
                            result, output = self.link([obj], flags, reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(core(output), (0x10000002, 1))
                            # A partial must carry the contract through another linker.
                            if flags == ['-r']:
                                partial = self.root / 'partial.o'
                                output.rename(partial)
                                result, output = self.link([partial], ['-pie'], reference)
                                self.assertEqual(result.returncode, 0, result.stderr)
                                self.assertEqual(core(output), (0x10000002, 1))

    def test_mismatched_schemas_are_refused_for_each_input_encoding(self):
        for markers in [('note', 'note'), ('attr', 'attr'), ('note', 'attr')]:
            for big in [False, True]:
                first = self.obj('_start', markers[0], big=big)
                second = self.obj('other', markers[1], schema=2, big=big)
                for flags in [['-pie'], ['-r']]:
                    for reference in [True, False]:
                        result, output = self.link([first, second], flags, reference)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(b'incompatible values of AArch64 PAuth', result.stderr)
                        self.assertFalse(output.exists())

    def test_missing_core_info_report_policy(self):
        first = self.obj('_start', 'attr')
        second = self.obj('other', 'none')
        for level in ['none', 'warning', 'error']:
            for reference in [True, False]:
                result, output = self.link([first, second], ['-pie', '-z', f'pauth-report={level}'], reference)
                self.assertEqual(result.returncode, 1 if level == 'error' else 0, result.stderr)
                if level != 'none':
                    self.assertIn(b'other.o', result.stderr)
                    self.assertIn(b'PAuth', result.stderr)
                if level != 'error':
                    self.assertEqual(core(output), (0x10000002, 1))

    def test_report_without_a_selected_contract_is_silent(self):
        plain = self.obj('_start', 'none')
        for level in ['none', 'warning', 'error']:
            for reference in [True, False]:
                result, output = self.link([plain], ['-pie', '-z', f'pauth-report={level}'], reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(b'PAuth', result.stderr)
                self.assertIsNone(core(output))

    def test_dso_contracts_do_not_select_or_conflict_with_object_contracts(self):
        for big in [False, True]:
            for marker in ['note', 'none']:
                provider = self.obj('provider', marker, schema=2, big=big)
                result, output = self.link([provider], ['-shared'], True)
                self.assertEqual(result.returncode, 0, result.stderr)
                dso = self.root / 'provider.so'
                output.rename(dso)
                for regular in ['note', 'none']:
                    main = self.obj('_start', regular, big=big)
                    for reference in [True, False]:
                        result, output = self.link([main, dso], ['-pie', '-z', 'pauth-report=error'], reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(core(output), (0x10000002, 1) if regular == 'note' else None)

    def test_dso_loader_notes_are_checked_even_when_section_notes_are_valid(self):
        for big in [False, True]:
            main = self.obj('_start', 'none', big=big)
            provider = self.obj('provider', 'note', big=big)
            result, output = self.link([provider], ['-shared'], True)
            self.assertEqual(result.returncode, 0, result.stderr)
            original = output.read_bytes()
            order = '>' if big else '<'
            phoff = struct.unpack_from(order + 'Q', original, 32)[0]
            phsize, phnum = struct.unpack_from(order + 'HH', original, 54)
            phdr = next(phoff + i * phsize for i in range(phnum)
                        if struct.unpack_from(order + 'I', original, phoff + i * phsize)[0] == 0x6474e553)
            valid = struct.pack(order + 'IIQQ', 0xc0000001, 16, 0x10000002, 1)
            for payload in [struct.pack(order + 'IIQ', 0xc0000001, 8, 1), valid + valid]:
                data = bytearray(original)
                while len(data) % 8:
                    data.append(0)
                offset = len(data)
                note = struct.pack(order + 'III', 4, len(payload), 5) + b'GNU\0' + payload
                data.extend(note)
                struct.pack_into(order + 'Q', data, phdr + 8, offset)
                struct.pack_into(order + 'QQQ', data, phdr + 32, len(note), len(note), 8)
                dso = self.root / 'loader-note.so'
                dso.write_bytes(data)
                for reference in [True, False]:
                    for needed in [[], ['--as-needed']]:
                        result, output = self.link([main, *needed, dso], ['-pie'], reference)
                        self.assertEqual(result.returncode, 1, (big, len(payload), reference, needed, result.stderr))
                        self.assertIn(b'PAUTH', result.stderr)
                        self.assertFalse(output.exists())

    def test_lld_symbol_donors_never_contribute_section_contracts(self):
        main = self.obj('_start', 'note')
        for marker in ['note', 'attr', 'none']:
            donor = self.obj('donor', marker, schema=2)
            for reference in [True, False]:
                result, output = self.link([main], [f'--just-symbols={donor}', '-pie'], reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(core(output), (0x10000002, 1))
                result, output = self.link([main], [f'--just-symbols={donor}', '-pie', '-z', 'pauth-report=error'], reference)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b'donor.o', result.stderr)
                self.assertFalse(output.exists())
        plain = self.obj('_start', 'none')
        donor = self.obj('donor', 'note')
        for reference in [True, False]:
            result, output = self.link([plain], [f'--just-symbols={donor}', '-pie', '-z', 'pauth-report=error'], reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIsNone(core(output))

    def test_gnu_symbol_donors_retain_notes_and_required_schema_attributes(self):
        gnu = self.root / 'ld'
        gnu.symlink_to(ARGS.bald)
        for big in [False, True]:
            for marker in ['note', 'attr', 'both']:
                main = self.obj('_start', 'note', big=big)
                for schema in [1, 2]:
                    donor = self.obj('donor', marker, schema=schema, big=big)
                    output = self.root / 'gnu'
                    output.unlink(missing_ok=True)
                    result = self.run_tool([gnu, '--no-fork', '--threads=1', main,
                                            f'--just-symbols={donor}', '-pie', '-o', output])
                    self.assertEqual(result.returncode, 0 if schema == 1 else 1, result.stderr)
                    if schema == 1:
                        self.assertEqual(core(output), (0x10000002, 1))
                    else:
                        self.assertIn(b'incompatible values of AArch64 PAuth', result.stderr)
                        self.assertIn(b'donor.o', result.stderr)
                        self.assertFalse(output.exists())

    def test_pauth_report_diagnoses_wrong_targets(self):
        assembly = self.root / 'x86.s'
        assembly.write_text('.text\n.globl _start\n_start: ret\n')
        obj = assembly.with_suffix('.o')
        result = self.run_tool([ARGS.clang, '--target=x86_64-linux-gnu', '-c', assembly, '-o', obj])
        self.assertEqual(result.returncode, 0, result.stderr)
        for reference in [True, False]:
            result, output = self.link([obj], ['-z', 'pauth-report=error'], reference)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b'only supported on aarch64', result.stderr.lower())


if __name__ == '__main__':
    unittest.main()
