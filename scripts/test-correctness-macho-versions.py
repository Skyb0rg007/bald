#!/usr/bin/env python3
"""Complete Mach-O version records, reference grammar and restarted edits."""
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
