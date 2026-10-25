#!/usr/bin/env python3
"""F36 serialized attribute histories, independently decoded from ELF output."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()


class AttributeHistories(unittest.TestCase):
    def test_arm_archive_selection_gc_stripping_and_restarted_edits(self):
        for target, endian, emulation in [('armv7-linux-gnueabi', '<', 'armelf_linux_eabi'),
                                          ('armebv7-linux-gnueabi', '>', 'armelfb_linux_eabi')]:
            for thin in [False, True]:
                for selected_default in [True, False]:
                    for changed in [1, 0, 1]:
                        objects = []
                        for index, tags in enumerate([[], [(25, 1)], [(25, changed)]]):
                            obj, section = self.attributes(target, b'aeabi', tags, endian, 'input' + str(index))
                            result = self.run_tool(['llvm-objcopy', '--add-symbol', f'wanted{index}=.text:0,global', obj])
                            self.assertEqual(result.returncode, 0, result.stderr)
                            objects.append(obj)
                        archive = self.root / 'attributes.a'
                        archive.unlink(missing_ok=True)
                        result = self.run_tool(['llvm-ar', 'rcsT' if thin else 'rcs', archive, *objects])
                        self.assertEqual(result.returncode, 0, result.stderr)
                        flags = ['-m', emulation, *(['--be8'] if endian == '>' else []), '--gc-sections', '-s', '-u', 'wanted1', '-u', 'wanted2']
                        if selected_default:
                            flags += ['-u', 'wanted0']
                        expected = 0 if selected_default or changed == 0 else 1
                        reference = self.run_tool([reference_lld('ld.lld'), *flags, archive, '-o', 'reference'])
                        self.assertEqual(reference.returncode, 0, reference.stderr)
                        reference_value = self.decoded(self.root / 'reference', section).get(25, 0)
                        # Pinned LLD drops an explicit zero promise here, but
                        # an extracted default-only object still lowers it.
                        self.assertEqual(reference_value, 0 if selected_default else 1)
                        saved = None
                        for cache in [str(self.root / 'attribute-cache'), 'off']:
                            self.env['BALD_CACHE'] = cache
                            result = self.run_tool([self.linker, '--no-fork', '--threads=1', '--stats',
                                                    '--incremental', *flags, archive, '-o', 'warm' if cache != 'off' else 'fresh'])
                            self.assertEqual(result.returncode, 0, result.stderr)
                            output = self.root / ('warm' if cache != 'off' else 'fresh')
                            self.assertEqual(self.decoded(output, section).get(25, 0), expected)
                            self.assertEqual(struct.unpack_from(endian + 'I', output.read_bytes(), 36)[0],
                                             struct.unpack_from(endian + 'I', (self.root / 'reference').read_bytes(), 36)[0])
                            if saved is None: saved = output.read_bytes()
                            else: self.assertEqual(output.read_bytes(), saved)
                            if os.environ.get('BALD_F36_TRACE'): print(result.stderr.decode(), flush=True)
                    self.env['BALD_CACHE'] = 'off'

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-f36-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = dict(os.environ, BALD_CACHE='off')
        self.linker = self.root / 'ld.lld'
        self.linker.symlink_to(BINARY)

    def run_tool(self, args):
        return subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                              capture_output=True, timeout=60)

    def attributes(self, target, vendor, tags, endian, name):
        source = self.root / f'{name}.s'
        source.write_text('.text\n')
        obj = self.root / f'{name}.o'
        result = self.run_tool(['clang', f'--target={target}', '-c', source, '-o', obj])
        self.assertEqual(result.returncode, 0, result.stderr)
        body = bytes(value for pair in tags for value in pair)
        sub = b'\1' + struct.pack(endian + 'I', 5 + len(body)) + body
        blob = b'A' + struct.pack(endian + 'I', 5 + len(vendor) + len(sub)) + vendor + b'\0' + sub
        path = self.root / f'{name}.attrs'
        path.write_bytes(blob)
        section = '.ARM.attributes' if vendor == b'aeabi' else '.gnu.attributes'
        action = '--update-section' if vendor == b'aeabi' else '--add-section'
        result = self.run_tool(['llvm-objcopy', action, f'{section}={path}', obj])
        self.assertEqual(result.returncode, 0, result.stderr)
        return obj, section

    def decoded(self, output, section):
        path = self.root / 'attrs.bin'
        result = self.run_tool(['llvm-objcopy', '--dump-section', f'{section}={path}', output])
        self.assertEqual(result.returncode, 0, result.stderr)
        data = path.read_bytes()
        endian = '<' if output.read_bytes()[5] == 1 else '>'
        self.assertEqual(data[0], ord('A'))
        if data == b'A':
            return {}
        length = struct.unpack_from(endian + 'I', data, 1)[0]
        self.assertEqual(length, len(data) - 1)
        start = data.index(0, 5) + 1
        self.assertEqual(data[start], 1)
        self.assertEqual(struct.unpack_from(endian + 'I', data, start + 1)[0], len(data) - start)
        tags = data[start + 5:]
        self.assertEqual(len(tags) % 2, 0)
        return dict(zip(tags[::2], tags[1::2]))

    def link(self, linker, inputs, name):
        output = self.root / name
        flags = ['--no-fork', '--threads=1'] if linker == self.linker else []
        header = inputs[0].read_bytes()
        endian = '<' if header[5] == 1 else '>'
        machine = struct.unpack_from(endian + 'H', header, 18)[0]
        emulation = {20: 'elf32ppc' if endian == '>' else 'elf32lppc',
                     40: 'armelf_linux_eabi' if endian == '<' else 'armelfb_linux_eabi',
                     243: 'elf32lriscv' if header[4] == 1 else 'elf64lriscv'}.get(machine)
        if emulation:
            flags += ['-m', emulation]
        result = self.run_tool([linker, *flags, '-r', '-o', output, *inputs])
        return result, output

    def test_arm_default_history_matches_reference(self):
        for target, endian in [('armv7-linux-gnueabi', '<'), ('armebv7-linux-gnueabi', '>')]:
            for tag in [14, 15, 25]:
                for history in [([], [(tag, 1)]), ([], [(tag, 1)], []), ([(tag, 1)], [], [(tag, 1)])]:
                    with self.subTest(target=target, tag=tag, history=history):
                        inputs = [self.attributes(target, b'aeabi', tags, endian, str(i))[0]
                                  for i, tags in enumerate(history)]
                        expected = None
                        for linker in [reference_lld('ld.lld'), self.linker]:
                            direct, output = self.link(linker, inputs, 'direct')
                            self.assertEqual(direct.returncode, 0, direct.stderr)
                            decoded = self.decoded(output, '.ARM.attributes')
                            # LLD 23.1.1 also resets an empty map after the
                            # middle default-only input. Keep this reference
                            # non-associativity explicit instead of using its
                            # strengthened promise as the ABI oracle.
                            if linker != self.linker and history[0]:
                                self.assertEqual(decoded.get(tag, 0), 1)
                                continue
                            self.assertEqual(decoded.get(tag, 0), 0)
                            if expected is None:
                                expected = decoded
                            self.assertEqual(decoded, expected)
                            if len(inputs) == 2:
                                continue
                            for left in [True, False]:
                                group = inputs[:2] if left else inputs[1:]
                                result, partial = self.link(linker, group, 'partial')
                                self.assertEqual(result.returncode, 0, result.stderr)
                                group = [partial, inputs[2]] if left else [inputs[0], partial]
                                result, final = self.link(linker, group, 'staged')
                                self.assertEqual(result.returncode, 0, result.stderr)
                                self.assertEqual(self.decoded(final, '.ARM.attributes'), expected)

    def test_powerpc_serialized_histories(self):
        for target, endian in [('powerpc-linux-gnu', '>'), ('powerpc64-linux-gnu', '>'), ('powerpc64le-linux-gnu', '<')]:
            for values in [(0, 1, 5), (5, 0, 9), (1, 5, 5), (0, 2, 1)]:
                with self.subTest(target=target, values=values):
                    inputs = [self.attributes(target, b'gnu', [(4, value)], endian, str(i))[0]
                              for i, value in enumerate(values)]
                    direct, output = self.link(self.linker, inputs, 'direct')
                    accepted = direct.returncode == 0
                    expected = self.decoded(output, '.gnu.attributes') if accepted else None
                    for left in [True, False]:
                        group = inputs[:2] if left else inputs[1:]
                        result, partial = self.link(self.linker, group, 'partial')
                        if result.returncode == 0:
                            group = [partial, inputs[2]] if left else [inputs[0], partial]
                            result, output = self.link(self.linker, group, 'staged')
                        self.assertEqual(result.returncode == 0, accepted, result.stderr)
                        if accepted:
                            self.assertEqual(self.decoded(output, '.gnu.attributes'), expected)
                        else:
                            self.assertIn(b'ABI', result.stderr)

    def test_riscv_isa_union_survives_two_partial_stages(self):
        for bits in [32, 64]:
            inputs = []
            for i, extensions in enumerate(['i', 'im', 'ima']):
                source = self.root / f'rv{i}.s'
                source.write_text('.text\nret\n')
                obj = source.with_suffix('.o')
                result = self.run_tool(['clang', f'--target=riscv{bits}-linux-gnu',
                                        f'-march=rv{bits}{extensions}',
                                        '-mabi=ilp32' if bits == 32 else '-mabi=lp64',
                                        '-c', source, '-o', obj])
                self.assertEqual(result.returncode, 0, result.stderr)
                inputs.append(obj)
            expected = None
            for linker in [reference_lld('ld.lld'), self.linker]:
                result, output = self.link(linker, inputs, 'direct')
                self.assertEqual(result.returncode, 0, result.stderr)
                def snapshot(path):
                    result = self.run_tool(['readelf', '-A', path])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = path.read_bytes()
                    offset = 36 if bits == 32 else 48
                    return result.stdout, struct.unpack_from('<I', data, offset)[0]
                if expected is None:
                    expected = snapshot(output)
                self.assertEqual(snapshot(output), expected)
                for left in [True, False]:
                    group = inputs[:2] if left else inputs[1:]
                    result, partial = self.link(linker, group, 'partial')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    group = [partial, inputs[2]] if left else [inputs[0], partial]
                    result, partial2 = self.link(linker, group, 'partial2')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result, final = self.link(linker, [partial2], 'staged')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(snapshot(final), expected)


if __name__ == '__main__':
    unittest.main()
