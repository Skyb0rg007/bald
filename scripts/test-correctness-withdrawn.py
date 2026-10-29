#!/usr/bin/env python3
"""Regressions for findings previously withdrawn from the correctness count."""
from pathlib import Path
import json
import sys
import unittest

from correctness_completion_support import Audit, macho


class Withdrawn(Audit):
    def test_f908_unsafe_dylibs_obey_fatal_warnings(self):
        obj = self.obj('lib', '.globl _f\n_f: ret\n', 'arm64-apple-macos')
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for safe in [False, True]:
            flags = ['-application_extension'] if safe else []
            result, path = self.link('ld64.lld', [obj], [*base, *flags],
                                     output='library.dylib', reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            yaml = self.root / 'library.tbd'
            yaml.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n'
                            'install-name: /usr/lib/libinput.dylib\n'
                            + ('' if safe else 'flags: [ not_app_extension_safe ]\n') + '...\n')
            js = self.root / 'library.json.tbd'
            js.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': {
                'target_info': [{'target': 'arm64-macos'}],
                'install_names': [{'name': '/usr/lib/libinput.dylib'}],
                'flags': [{'attributes': [] if safe else ['not_app_extension_safe']}],
            }}))
            for library in [path, yaml, js]:
                flags = [*base, '-application_extension']
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [library], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(b'unsafe dylib' in result.stderr, not safe, result.stderr)
                    result, _ = self.link('ld64.lld', [library], [*flags, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode == 0, safe, result.stderr)
                for _ in range(2):
                    _, warning = self.compare('ld64.lld', [library], flags)
                    self.assertEqual('unsafe dylib' in warning, not safe, warning)

    def test_f908_invalid_directive_versions_obey_fatal_warnings(self):
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for directive, field in [
            ('$ld$install_name$osBAD$/new', 'os'),
            ('$ld$previous$/old$$1$BAD$14$_f$', 'start'),
            ('$ld$previous$/old$$1$10$BAD$_f$', 'end'),
            ('$ld$previous$/old$BAD$1$10$14$_f$', 'compatibility'),
            ('$ld$hide$osBAD$_f', 'hidden'),
            ('$ld$previous$/old$BAD$2$10$14$_f$', None),
            ('$ld$previous$/old$BAD$1$14$15$_f$', None),
            ('$ld$install_name$os12$/new', None),
        ]:
            stub = self.root / 'directive.tbd'
            stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n'
                            'install-name: /usr/lib/libinput.dylib\nexports:\n'
                            f"  - targets: [ arm64-macos ]\n    symbols: [ '{directive}' ]\n...\n")
            for reference in [True, False]:
                for fatal in [False, True]:
                    result, _ = self.link('ld64.lld', [stub],
                                          [*base, *(['-fatal_warnings'] if fatal else [])],
                                          reference=reference)
                    self.assertEqual(result.returncode == 0, not (fatal and field),
                                     (directive, reference, result.stderr))
                    if field:
                        self.assertIn(f'failed to parse {field} version'.encode(), result.stderr)
            for _ in range(2):
                _, warning = self.compare('ld64.lld', [stub], base)
                self.assertEqual('failed to parse' in warning, field is not None)

    def test_f908_objc_imageinfo_warns_and_normalizes(self):
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for record, warning in [('.byte 0', b'invalid __objc_imageinfo size'),
                                ('.long 1, 0', b'invalid __objc_imageinfo version'),
                                ('.long 0, 64', None)]:
            obj = self.obj('info', '.section __DATA,__objc_imageinfo,regular,no_dead_strip\n'
                           + record + '\n', 'arm64-apple-macos')
            for reference in [True, False]:
                result, image = self.link('ld64.lld', [obj], base, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                if warning:
                    self.assertIn(warning, result.stderr)
                data = next(value[3] for key, value in macho(image)['sections'].items()
                            if key[1] == '__objc_imageinfo')
                self.assertEqual(len(data), 8)
                self.assertEqual(data, bytes(8) if warning else bytes([0, 0, 0, 0, 64, 0, 0, 0]))
                result, _ = self.link('ld64.lld', [obj], [*base, '-fatal_warnings'], reference=reference)
                self.assertEqual(result.returncode == 0, warning is None, result.stderr)

    def test_f908_private_exports_obey_fatal_warnings(self):
        for arch, target in [('x86_64', 'x86_64-apple-macos'), ('arm64', 'arm64-apple-macos')]:
            obj = self.obj('hidden', '.globl _private\n.private_extern _private\n_private: ret\n', target)
            public = self.obj('public', '.globl _public\n_public: ret\n', target)
            base = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-dylib',
                    '-install_name', '/usr/lib/libtest.dylib']
            flags = [*base, '-exported_symbol', '_private']
            for reference in [True, False]:
                result, _ = self.link('ld64.lld', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'cannot export hidden symbol _private', result.stderr)
                result, _ = self.link('ld64.lld', [obj], [*flags, '-fatal_warnings'], reference=reference)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                for objects, exports in [([obj], []), ([public], ['-exported_symbol', '_public'])]:
                    result, _ = self.link('ld64.lld', objects, [*base, *exports, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
            for _ in range(2):
                _, warning = self.compare('ld64.lld', [obj], flags)
                self.assertIn('cannot export hidden symbol _private', warning)
                self.assertEqual(warning.count('cannot export hidden symbol _private'), 1)
            self.assertIn('null-link', self.routes[-1]['stderr'])
            self.compare('ld64.lld', [obj], [*flags, '-fatal_warnings'], success=False)
            hidden = self.obj('weak-hidden', '.globl _weak\n.weak_definition _weak\n'
                              '.private_extern _weak\n_weak: ret\n', target)
            visible = self.obj('weak-visible', '.globl _weak\n.weak_definition _weak\n'
                               '_weak: ret\n', target)
            for reference in [True, False]:
                for objects in [[hidden, visible], [visible, hidden]]:
                    result, _ = self.link('ld64.lld', objects,
                                          [*base, '-exported_symbol', '_weak', '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_f908_ignored_options_obey_fatal_warnings(self):
        (self.root / 'libSystem.tbd').write_text(
            '--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n'
            'install-name: /usr/lib/libSystem.B.dylib\n...\n')
        for arch, target in [('x86_64', 'x86_64-apple-macos'), ('arm64', 'arm64-apple-macos')]:
            obj = self.obj('main', '.globl _main\n_main: ret\n', target)
            base = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-e', '_main',
                    '-L.', '-lSystem']
            for option, warning in [
                (['-mark_dead_strippable_dylib'], b'only has effect with -dylib'),
                (['-why_live', '_main'], b'no effect without -dead_strip'),
            ]:
                for reference in [True, False]:
                    with self.subTest(arch=arch, option=option, reference=reference):
                        result, _ = self.link('ld64.lld', [obj], [*base, *option], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(warning, result.stderr)
                        result, _ = self.link('ld64.lld', [obj], [*base, *option, '-fatal_warnings'],
                                              reference=reference)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                # Exercise repeated links and a fatal failure followed by recovery.
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option, '-fatal_warnings'], success=False)
                self.compare('ld64.lld', [obj], [*base, *option])
            for flags in [
                ['-dylib', '-mark_dead_strippable_dylib'],
                ['-why_live', '_main', '-dead_strip'],
                [],
            ]:
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [obj], [*base, *flags, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    Withdrawn.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
