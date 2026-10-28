#!/usr/bin/env python3
"""F1042/F1043: real frontend banners and GNU linker-warning contracts."""
from pathlib import Path
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
MESSAGE = b'F1043 use the replacement'
STACK = '\n.section .note.GNU-stack,"",@progbits\n'


class Diagnostics(Audit):
    def provider(self, flags='', message=MESSAGE):
        escaped = ''.join('\\%03o' % b for b in message + b'\0')
        return self.obj('provider-' + flags, '.text\n.globl foo\n.type foo,@function\n'
                        'foo: mov $42,%eax; ret\n.section .gnu.warning.foo,"' + flags +
                        '",@progbits' + (',1' if 'M' in flags else '') +
                        '\n.ascii "' + escaped + '"\n' + STACK)

    def user(self, kind='strong'):
        decl = '.weak foo\n' if kind == 'weak' else ''
        body = 'mov $60,%eax; xor %edi,%edi; syscall' if kind == 'unused' else 'call foo; mov %eax,%edi; mov $60,%eax; syscall'
        return self.obj('user-' + kind, '.text\n.globl _start\n' + decl + '_start: ' + body + STACK)

    def library(self, obj, output='libwarning.so', candidate=False):
        result, image = self.link('bald', [obj], ['-shared', '--soname=' + output],
                                  output=output, reference=not candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('.gnu.warning.foo', elf(image)['sections'])
        return image

    def check(self, mode, objects, flags=(), warning=True, fatal=False):
        for reference in [True, False]:
            result, image = self.link(mode, objects, [*flags, *(['--fatal-warnings'] if fatal else [])],
                                      output=('reference-' if reference else 'candidate-') + str(len(flags)),
                                      reference=reference)
            self.assertEqual(result.returncode == 0, not (warning and fatal), result.stderr)
            self.assertEqual(MESSAGE in result.stderr, warning, result.stderr)
            if result.returncode == 0 and '-shared' not in flags and '-r' not in flags:
                self.assertFalse(any(name.startswith('.gnu.warning.') for name in elf(image)['sections']))

    def test_F1042_libtool_banner_patterns(self):
        # libtool 2.4.6 and shipped 2.4.7 configure scripts first detect GNU,
        # then rule out anonymous versioning on binutils older than 2.11.
        gnu = 'case "$1" in *GNU*|*"with BFD"*) exit 0;; *) exit 1;; esac'
        legacy = 'case "$1" in *GNU\\ gold*) exit 0;; *\\ [01].*|*\\ 2.[0-9].*|*\\ 2.10.*) exit 1;; *) exit 0;; esac'
        for mode in ['bald', 'ld.lld']:
            for flag in ['-v', '--version']:
                result = self.tool([self.root / mode, flag])
                self.assertEqual(result.returncode, 0, result.stderr)
                banner = (result.stdout + result.stderr).decode().strip()
                self.assertIn('LLD' if mode == 'ld.lld' else 'GNU ld', banner)
                self.assertEqual(self.tool(['sh', '-c', gnu, 'probe', banner]).returncode, 0, banner)
                self.assertEqual(self.tool(['sh', '-c', legacy, 'probe', banner]).returncode, 0, banner)
                # Both the intended parenthesis stripping and the ineffective
                # variant found in shipped configure files retain acceptance.
                for expression in ['s/(.*)//', r's/(^)\+)\s\+//']:
                    stripped = subprocess.run(['sed', expression], input=banner.encode(), capture_output=True, check=True).stdout.decode()
                    self.assertEqual(self.tool(['sh', '-c', legacy, 'probe', stripped]).returncode, 0, stripped)
        self.assertNotEqual(self.tool(['sh', '-c', legacy, 'probe', 'GNU ld (bald 1.0.0; GNU Binutils compatible) 2.44']).returncode, 0)
        self.assertNotEqual(self.tool(['sh', '-c', gnu, 'probe', 'bald LLD 23.1.1 compatible (bald 1.0.0)']).returncode, 0)

    def test_F1043_DSO_strong_references_and_fatal_warnings(self):
        user = self.user()
        for flags in ['', 'a']:
            lib = self.library(self.provider(flags), 'lib' + flags + '.so')
            for request in [[], ['--as-needed'], ['-shared']]:
                for fatal in [False, True]:
                    self.check('bald', [user, lib], request, fatal=fatal)
                    self.check('ld.lld', [user, lib], request, warning=False, fatal=fatal)

    def test_F1043_DSO_unused_weak_and_overridden_are_quiet(self):
        lib = self.library(self.provider())
        override = self.obj('override', '.text\n.globl foo\n.type foo,@function\nfoo: ret' + STACK)
        for kind in ['unused', 'weak', 'strong']:
            for flags in [[], ['--as-needed']]:
                objects = [self.user(kind), *([override] if kind == 'strong' else []), lib]
                self.check('bald', objects, flags, warning=False, fatal=True)

    def test_F1043_allocated_object_warnings_are_not_loaded(self):
        user = self.user()
        for flags in ['', 'a', 'e', 'ae']:
            provider = self.provider(flags)
            self.check('bald', [user, provider])
            self.check('bald', [user, provider], fatal=True)
        # Preserve the existing LLD allocated-section behavior.
        result, image = self.link('ld.lld', [user, self.provider('a')])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(MESSAGE, result.stderr)
        self.assertIn('.gnu.warning.foo', elf(image)['sections'])

    def test_F1043_shared_and_partial_products_preserve_future_warnings(self):
        user = self.user()
        for flags in ['', 'a']:
            provider = self.provider(flags)
            lib = self.library(provider, 'bald' + flags + '.so', candidate=True)
            self.check('bald', [user, lib], fatal=True)
            result, partial = self.link('bald', [provider], ['-r'], output='partial.o')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('.gnu.warning.foo', elf(partial)['sections'])
            self.check('bald', [user, partial], fatal=True)

    def test_F1043_command_line_undefined_triggers_DSO_warning(self):
        self.check('bald', [self.user('unused'), self.library(self.provider())], ['-u', 'foo'], fatal=True)

    def test_F1043_versioned_reference_keeps_exact_warning_identity(self):
        obj = self.obj('versioned', '.text\n.globl implementation\n.type implementation,@function\nimplementation: ret\n.symver implementation,foo@V1\n.section .gnu.warning.foo,"",@progbits\n.asciz "' + MESSAGE.decode() + '"' + STACK)
        version = self.root / 'version.map'; version.write_text('V1 {};')
        result, lib = self.link('bald', [obj], ['-shared', '--version-script=' + str(version)], output='version.so', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        user = self.obj('version-user', '.text\n.globl _start\n.symver foo,foo@V1\n_start: call foo' + STACK)
        self.check('bald', [user, lib], warning=False, fatal=True)

    def test_F1043_retained_links_replay_and_refresh_DSO_warnings(self):
        user = self.user()
        lib = self.library(self.provider())
        for _ in range(2):
            _, stderr = self.compare('bald', [user, lib])
            self.assertIn(MESSAGE.decode(), stderr)
        # Change a DSO's warning without changing its pathname.
        replacement = MESSAGE.replace(b'replacement', b'alternative')
        self.library(self.provider(message=replacement))
        _, stderr = self.compare('bald', [user, lib])
        self.assertIn(replacement.decode(), stderr)
        self.assertNotIn(MESSAGE.decode(), stderr)
        self.compare('bald', [user, lib], ['--fatal-warnings'], success=False)

    def test_F1043_GC_collects_message_without_suppressing_diagnostic(self):
        user = self.user()
        for section_flags in ['', 'a', 'aMS']:
            provider = self.provider(section_flags)
            for shared in [False, True]:
                flags = ['--gc-sections', *(['-shared'] if shared else [])]
                for fatal in [False, True]:
                    self.check('bald', [user, provider], flags, fatal=fatal)

    def test_F1043_partial_entry_and_forced_object_warning_contracts(self):
        provider = self.provider('a')
        for request in [['-u', 'foo'], ['-e', 'foo']]:
            for partial in [False, True]:
                for fatal in [False, True]:
                    self.check('bald', [self.user('unused'), provider],
                               [*request, *(['-r'] if partial else [])], fatal=fatal)
        for fatal in [False, True]:
            self.check('bald', [self.user(), provider], ['-r'], fatal=fatal)
        self.check('bald', [self.user('weak'), provider], warning=False, fatal=True)

    def test_F1043_glibc_mktemp_warning_and_fatal_policy(self):
        source = self.root / 'mktemp.c'
        source.write_text('#include <stdlib.h>\nint main(void){char s[]="/tmp/bald-XXXXXX";return mktemp(s)[0]?0:1;}\n')
        (self.root / 'ld').symlink_to(self.binary)
        for candidate in [False, True]:
            for fatal in [False, True]:
                image = self.root / ('glibc-' + str(candidate) + str(fatal))
                result = self.tool(['gcc', *(['-B' + str(self.root)] if candidate else []),
                                    source, *(['-Wl,--fatal-warnings'] if fatal else []), '-o', image])
                self.assertEqual(result.returncode == 0, not fatal, result.stderr)
                self.assertIn(b'mktemp', result.stderr)
                self.assertIn(b'dangerous', result.stderr)
                if not fatal:
                    self.assertEqual(self.tool([image]).returncode, 0)

    def test_F1043_native_DSO_consumer_still_executes(self):
        lib = self.library(self.provider())
        # The linker diagnostics must not change dynamic binding or code.
        loader = next(Path('/lib64').glob('ld-linux-x86-64.so.*'))
        result, image = self.link('bald', [self.user(), lib], ['--dynamic-linker=' + str(loader), '-rpath', str(self.root)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MESSAGE, result.stderr)
        self.assertEqual(self.tool([image]).returncode, 42)


if __name__ == '__main__':
    unittest.main()
