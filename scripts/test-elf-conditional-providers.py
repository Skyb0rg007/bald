#!/usr/bin/env python3
"""F16: GNU archive demand observes actual as-needed DSO activation."""
import os
import itertools
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')
LLD = reference_lld('ld.lld')


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires the native x86-64 ELF loader')
class ConditionalProviders(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-conditional-dso-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'ld.lld').symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='0', LD_LIBRARY_PATH=str(self.root))
        self.obj('provider', '.text\n.globl foo,bar\n.type foo,@function\n'
                 'foo: mov $7,%eax; ret\n.type bar,@function\nbar: mov $99,%eax; ret\n')
        self.tool([GNU, '-shared', '-soname', 'libprovider.so', 'provider.o', '-o', 'libprovider.so'])
        self.obj('user', '.text\n.globl user\n.type user,@function\nuser: jmp foo@PLT\n')
        for direct in [False, True]:
            name = 'libuser.so' if direct else 'libfree.so'
            self.tool([GNU, '-shared', '-soname', name, 'user.o',
                       *(['libprovider.so'] if direct else []), '-o', name])
        self.obj('member', '.text\n.globl foo\n.type foo,@function\n'
                 'foo: mov $42,%eax; ret\n.globl extracted\n.set extracted,23\n')
        self.tool(['ar', 'rcs', 'libmember.a', 'member.o'])
        self.obj('caller', '.text\n.globl caller\ncaller: jmp foo@PLT\n')
        self.tool(['ar', 'rcs', 'libcaller.a', 'caller.o'])

    def tool(self, args, cache='0'):
        result = subprocess.run(list(map(str, args)), cwd=self.root,
                                env=dict(self.env, BALD_CACHE=cache),
                                capture_output=True, text=True, timeout=45)
        self.assertEqual(result.returncode, 0, f'{args}\n{result.stderr}')
        return result

    def obj(self, name, source):
        (self.root / (name + '.s')).write_text(source)
        self.tool(['as', name + '.s', '-o', name + '.o'])

    def observation(self):
        symbols = self.tool(['readelf', '-sW', 'out']).stdout
        dynamic = self.tool(['readelf', '-dW', 'out']).stdout
        needed = sorted(line.split('[')[1].split(']')[0]
                        for line in dynamic.splitlines() if '(NEEDED)' in line)
        runtime = subprocess.run([self.root / 'out'], env=self.env, timeout=10,
                                 capture_output=True, text=True)
        if runtime.returncode == 127:
            self.assertIn('undefined symbol: foo', runtime.stderr)
        else:
            self.assertIn(runtime.returncode, [7, 23, 42], runtime.stderr)
        return any(line.split()[-1:] == ['extracted'] for line in symbols.splitlines()), needed, runtime.returncode

    def test_references_providers_orders_and_personalities(self):
        for source in ['direct', 'archive', 'dso-needed', 'dso-free', 'dso-dropped', 'dso-retained']:
            call = 'foo' if source == 'direct' else 'caller' if source == 'archive' else 'user'
            code = 'mov $23,%eax' if source == 'dso-dropped' else f'call {call}@PLT'
            if source == 'dso-retained': code = 'call bar@PLT\n' + code
            self.obj('main', '.text\n.globl _start\n_start:\n' + code +
                     '\nmov %eax,%edi; mov $60,%eax; syscall\n')
            inputs = ['main.o']
            if source == 'archive': inputs += ['libcaller.a']
            if source.startswith('dso'):
                if source == 'dso-dropped': inputs += ['--as-needed']
                inputs += ['libfree.so' if source == 'dso-free' else 'libuser.so', '--no-as-needed']
            for as_needed, provider_first, grouped in itertools.product([False, True], repeat=3):
                provider = ['--as-needed' if as_needed else '--no-as-needed', 'libprovider.so']
                tail = [*provider, 'libmember.a'] if provider_first else ['libmember.a', *provider]
                if grouped: tail = ['--start-group', *tail, '--end-group']
                for reference, candidate in [(GNU, BINARY), (LLD, self.root / 'ld.lld')]:
                    args = ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2', *inputs, *tail, '-o', 'out']
                    self.tool([reference, *args])
                    expected = self.observation()
                    # LLD intentionally permits this unresolved shared reference.
                    if expected[2] == 127:
                        self.assertEqual((reference, source, as_needed, provider_first),
                                         (LLD, 'dso-free', True, True))
                    for workers, cache in [(1, '0'), (4, '0'), (1, str(self.root / 'cache')),
                                           (1, str(self.root / 'cache'))]:
                        self.tool([candidate, '--no-fork', f'--threads={workers}',
                                   '--why-extract=why.txt', *args], cache=cache)
                        found = self.observation()
                        with self.subTest(source=source, needed=as_needed, grouped=grouped,
                                          first=provider_first, personality=str(reference),
                                          workers=workers, cache=cache):
                            self.assertEqual(found, expected)
                        if found[0]:
                            self.assertIn('foo', (self.root / 'why.txt').read_text())

    def test_dependency_cycle_and_archive_activated_provider(self):
        # user -> provider -> user is an actual DT_NEEDED cycle. The archive
        # introduces activation's only demand after both conditional providers.
        self.tool([GNU, '-shared', '-soname', 'libprovider.so', 'provider.o',
                   '--no-as-needed', 'libuser.so', '-o', 'libprovider.so'])
        self.obj('activation', '.text\n.globl activation\n.type activation,@function\n'
                 'activation: mov $42,%eax; ret\n')
        self.tool([GNU, '-shared', '-soname', 'libactivation.so', 'activation.o', '-o', 'libactivation.so'])
        self.obj('member', '.text\n.globl foo\n.type foo,@function\nfoo: jmp activation@PLT\n'
                 '.globl extracted\n.set extracted,23\n')
        self.tool(['ar', 'rcs', 'libmember.a', 'member.o'])
        self.obj('main', '.text\n.globl _start\n_start: call user@PLT\n'
                 'mov %eax,%edi; mov $60,%eax; syscall\n')
        for grouped in [False, True]:
            for order in [['libprovider.so', 'libactivation.so'], ['libactivation.so', 'libprovider.so']]:
                tail = ['--as-needed', *order, 'libmember.a']
                if grouped:
                    tail = ['--start-group', *tail, '--end-group']
                args = ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2', 'main.o', 'libuser.so', *tail, '-o', 'out']
                # An ungrouped GNU link can reject a provider encountered too
                # early; compare rejection too, without pretending it ran.
                results = []
                for driver in [GNU, BINARY]:
                    p = subprocess.run(list(map(str, [driver, *([] if driver == GNU else ['--no-fork', '--threads=1']), *args])),
                        cwd=self.root, env=self.env, capture_output=True, text=True, timeout=30)
                    self.assertNotIn('panicked', p.stderr)
                    results.append((p.returncode == 0, self.observation() if p.returncode == 0 else None))
                self.assertEqual(*results, (grouped, order))

    def test_another_retained_shadow_still_suppresses_extraction(self):
        self.obj('second', '.text\n.globl foo\n.type foo,@function\nfoo: mov $11,%eax; ret\n')
        self.tool([GNU, '-shared', '-soname', 'libsecond.so', 'second.o', '-o', 'libsecond.so'])
        self.obj('main', '.text\n.globl _start\n_start: call user@PLT\n'
                 'mov %eax,%edi; mov $60,%eax; syscall\n')
        for libraries in [('libprovider.so', 'libsecond.so'), ('libsecond.so', 'libprovider.so')]:
            expected = None
            for linker in [GNU, BINARY]:
                flags = ['--no-fork', '--threads=4'] if linker == BINARY else []
                self.tool([linker, *flags, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                           'main.o', 'libuser.so', '--as-needed', *libraries, 'libmember.a', '-o', 'out'])
                symbols = self.tool(['readelf', '-sW', 'out']).stdout
                needed = self.tool(['readelf', '-dW', 'out']).stdout
                runtime = subprocess.run([self.root / 'out'], env=self.env, capture_output=True, timeout=10)
                found = ('extracted' in symbols, 'libsecond.so' in needed, runtime.returncode)
                self.assertFalse(found[0])
                self.assertIn(found[2], [7, 11])
                if expected is None: expected = found
                else: self.assertEqual(found, expected)


if __name__ == '__main__':
    unittest.main()
