#!/usr/bin/env python3
"""F55: complete Mach-O version records, reference grammar and restarted edits."""
import os
from pathlib import Path
import shlex
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


def records(path):
    result = {}
    for command, data in macho(path)['commands']:
        if command == 13:  # LC_ID_DYLIB
            result['identity'] = struct.unpack_from('<II', data, 16)
        elif command == 0x32:  # LC_BUILD_VERSION
            result['deployment'] = struct.unpack_from('<III', data, 8)
        elif command == 0x24:  # LC_VERSION_MIN_MACOSX
            result['deployment'] = (1, *struct.unpack_from('<II', data, 8))
    return result


class Versions(Audit):
    def flags(self, arch, deployment=True):
        return ['-arch', arch, '-dylib', '-no_uuid', '-install_name', '/versions',
                *(['-platform_version', 'macos', '11', '11'] if deployment else [])]

    def object(self, arch):
        return self.obj(arch, '.text\n.globl _foo\n_foo: ret\n', arch + '-apple-macos11')

    def reference_pair(self, obj, flags, success=True):
        reference, ref = self.link('ld64.lld', [obj], flags, reference=True, output='reference')
        candidate, out = self.link('ld64.lld', [obj], flags)
        self.assertEqual(reference.returncode == 0, success, reference.stderr)
        self.assertEqual(candidate.returncode == 0, success, candidate.stderr)
        if success:
            self.assertEqual(records(out), records(ref))
        else:
            self.assertIn(b'version', candidate.stderr)
            option = next((flag for flag in flags if flag in [
                '-current_version', '-compatibility_version', '-dylib_current_version',
                '-dylib_compatibility_version']), '-platform_version')
            self.assertIn(option.encode(), candidate.stderr)
        return out

    def test_dylib_identity_grammar_aliases_and_packed_records(self):
        valid = [('0', 0), ('1.', 0x10000), ('.2', 0x20000), ('..3', 0x30000),
                 ('1..3', 0x10300), ('.1..2...3.', 0x10203), ('1.2.3..', 0x10203),
                 ('0001..0002', 0x10200), ('..65535', 0xffff0000),
                 ('65535.255.255', 0xffffffff)]
        invalid = ['', '.', '..', '...', '+1', '1.+2', '1.2.+3', '1.-2', ' 1',
                   '1 ', '1x', '１', '1.2.3.0', '65536', '1.256', '1.2.256', '4294967296']
        for arch in ['x86_64', 'arm64']:
            obj = self.object(arch)
            for flag in ['-current_version', '-compatibility_version',
                         '-dylib_current_version', '-dylib_compatibility_version']:
                for value, packed in valid:
                    with self.subTest(arch=arch, flag=flag, value=value):
                        out = self.reference_pair(obj, [*self.flags(arch), flag, value])
                        index = int('compatibility' in flag)
                        self.assertEqual(records(out)['identity'][index], packed)
                for value in invalid:
                    with self.subTest(arch=arch, flag=flag, invalid=value):
                        self.reference_pair(obj, [*self.flags(arch), flag, value], success=False)

    def test_deployment_grammar_keeps_explicit_components(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.object(arch)
            for field in [0, 1]:
                for value, packed in [('0', 0), ('11', 0xb0000), ('11.2', 0xb0200),
                                      ('011.002.003', 0xb0203), ('65535.255.255', 0xffffffff)]:
                    versions = ['11', '11']
                    versions[field] = value
                    with self.subTest(arch=arch, field=field, value=value):
                        out = self.reference_pair(obj, [*self.flags(arch, False),
                                                      '-platform_version', 'macos', *versions])
                        self.assertEqual(records(out)['deployment'][field + 1], packed)
                for value in ['', '.', '..', '.11', '11.', '11..2', '+11', '11.+2', '11.2.3.0']:
                    versions = ['11', '11']
                    versions[field] = value
                    self.reference_pair(obj, [*self.flags(arch, False),
                                             '-platform_version', 'macos', *versions], success=False)
            # LLVM truncates these deployment fields. Bald's existing safety
            # policy rejects them; do not broaden it to wrapped output values.
            for value in ['65536', '11.256', '11.2.256']:
                candidate, _ = self.link('ld64.lld', [obj], [*self.flags(arch, False),
                                        '-platform_version', 'macos', value, '11'])
                self.assertNotEqual(candidate.returncode, 0)
            # LLD leaves the legacy flags unimplemented. Check Bald's established
            # supported path independently, including SDK ordering and override.
            for legacy in ['-macos_version_min', '-macosx_version_min']:
                flags = [*self.flags(arch, False), '-sdk_version', '12.3', legacy, '11.2']
                result, out = self.link('ld64.lld', [obj], flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(records(out)['deployment'], (1, 0xb0200, 0xc0300))
                for invalid in ['.11', '11.', '11..2', '+11']:
                    result, _ = self.link('ld64.lld', [obj], [*self.flags(arch, False), legacy, invalid])
                    self.assertNotEqual(result.returncode, 0)

    def test_response_edits_retained_fresh_and_failure_restoration(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.object(arch)
            response = self.root / 'versions.rsp'
            flags = [*self.flags(arch), '@' + str(response)]
            for value, expected in [('1.2.3', 0x10203), ('1..3', 0x10300),
                                    ('.2', 0x20000), ('+1', None), ('', None),
                                    ('65535.255.255', 0xffffffff), ('1.2.3..', 0x10203)]:
                response.write_text(shlex.join(['-current_version', value,
                                               '-compatibility_version', '1..2']) + '\n')
                for _ in range(2):
                    image, log = self.compare('ld64.lld', [obj], flags, success=expected is not None)
                    if expected is not None:
                        self.assertEqual(records(image)['identity'], (expected, 0x10200))
                if expected is not None:
                    self.assertIn('null-link:', log)
            # Stable response path, edited deployment spellings, independent bytes.
            flags = [*self.flags(arch, False), '@' + str(response)]
            for value in ['11.2', '11..2', '11.2.3', '.11', '12']:
                response.write_text('-platform_version macos ' + value + ' 13.1\n')
                good = value not in ['11..2', '.11']
                self.compare('ld64.lld', [obj], flags, success=good)
                image, log = self.compare('ld64.lld', [obj], flags, success=good)
                if good:
                    self.assertIn('null-link:', log)

    @unittest.skipUnless(os.environ.get('BALD_VERSIONS_OLD_BINARY'), 'old binary required for migration')
    def test_old_binary_cache_cannot_preserve_sparse_values(self):
        old = Path(os.environ['BALD_VERSIONS_OLD_BINARY']).resolve()
        for arch in ['x86_64', 'arm64']:
            obj = self.object(arch)
            response = self.root / 'versions.rsp'
            response.write_text('-current_version 1..3\n')
            flags = [*self.flags(arch), '@' + str(response)]
            link = self.root / 'ld64.lld'
            link.unlink()
            link.symlink_to(old)
            image, log = self.compare('ld64.lld', [obj], flags)
            self.assertEqual(records(image)['identity'][0], 0x10003)
            link.unlink()
            link.symlink_to(self.binary)
            image, log = self.compare('ld64.lld', [obj], flags)
            self.assertEqual(records(image)['identity'][0], 0x10300)
            image, log = self.compare('ld64.lld', [obj], flags)
            self.assertIn('null-link:', log)


if __name__ == '__main__':
    unittest.main()
