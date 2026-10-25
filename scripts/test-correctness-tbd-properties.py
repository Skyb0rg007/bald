#!/usr/bin/env python3
"""F7 R6/R8/R9: resolved YAML nodes, CR framing, real retained/fresh images."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


class TbdProperties(Audit):
    def dependencies(self, path):
        output = []
        for cmd, data in macho(path)['commands']:
            if cmd in [0xc, 0x80000018, 0x8000001f, 0x80000023]:
                at, _, current, compat = struct.unpack_from('<IIII', data, 8)
                output.append((data[at:].split(b'\0', 1)[0], current, compat))
        return sorted(output)

    def variants(self, arch):
        base = f'''--- !tapi-tbd
tbd-version: 4
targets: [ {arch}-macos ]
install-name: /usr/lib/libTest.dylib
current-version: 2.3.4
compatibility-version: 1.2.3
exports:
  - targets: [ {arch}-macos ]
    symbols: [ _foo ]
...
'''
        yield 'ordinary', base
        for property in ['&value', '!!str']:
            for value in ['/usr/lib/libTest.dylib', '2.3.4', '1.2.3', '_foo', arch + '-macos']:
                yield property + value, base.replace(value, property + ' ' + value, 1)
        for key, value in [('install-name', '/usr/lib/libTest.dylib'), ('current-version', '2.3.4'), ('compatibility-version', '1.2.3')]:
            yield key + '-alias', base.replace(key + ': ' + value, 'parent-umbrella:\n  - targets: [ ' + arch + '-macos ]\n    umbrella: &value ' + value + '\n' + key + ': *value')
        yield 'symbol-alias', base.replace('exports:', 'parent-umbrella:\n  - targets: [ ' + arch + '-macos ]\n    umbrella: &value _foo\nexports:').replace('[ _foo ]', '[ *value ]')
        for name, spelling in [('cr', '\r'), ('crlf', '\r\n')]:
            yield name, base.replace('\n', spelling)
            yield name + '-comment', base.replace('install-name:', '# comment [ ignored\ninstall-name:').replace('[ _foo ]', '[\n       _foo, # comment ] ignored\n    ]').replace('\n', spelling)
        yield 'ordinary-reset', base

    def test_reference_metadata_and_retained_fresh_outputs(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch + '-apple-macos11')
            flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
            stub = self.root / 'provider.tbd'
            for label, text in self.variants(arch):
                with self.subTest(arch=arch, label=label):
                    stub.write_bytes(text.encode())
                    ref, reference = self.link('ld64.lld', [obj, stub], flags, output='reference', reference=True)
                    self.assertEqual(ref.returncode, 0, ref.stderr.decode())
                    image, _ = self.compare('ld64.lld', [obj, stub], flags)
                    self.assertEqual(self.dependencies(image), [(b'/usr/lib/libTest.dylib', 0x20304, 0x10203)])
                    self.assertEqual(self.dependencies(image), self.dependencies(reference))
                    imports = macho(image)['symbols']
                    self.assertEqual(imports['_foo'][0] & 14, 0)

    def test_alias_container_selection_full_links(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch + '-apple-macos11')
            flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
            stub = self.root / 'provider.tbd'
            base = f'''--- !tapi-tbd
tbd-version: 4
targets: &targets [ {arch}-macos ]
install-name: /usr/lib/libTest.dylib
exports: &entries
  - &entry
    targets: *targets
    symbols: [ _foo ]
reexports: *entries
...
'''
            literal = base.replace('&targets ', '').replace('&entries', '').replace('&entry', '').replace('*targets', '[ ' + arch + '-macos ]').replace('reexports: *entries', '').replace('  - \n    targets:', '  - targets:')
            # Container aliases are repair requirements beyond the original
            # four scalar fixtures; compare emitted output with a literal stub.
            for text in [literal, base, base.replace('reexports: *entries', 'reexports: [ *entry ]'), base.replace('symbols: [ _foo ]', 'symbols: [ _other ]'), base]:
                stub.write_text(text)
                reference, ref = self.link('ld64.lld', [obj, stub], flags, output='reference', reference=True)
                self.assertEqual(reference.returncode == 0, '_other' not in text, reference.stderr.decode())
                image, _ = self.compare('ld64.lld', [obj, stub], flags, success='_other' not in text)
                if '_other' not in text:
                    self.assertEqual(self.dependencies(image), self.dependencies(ref))


if __name__ == '__main__':
    unittest.main()
