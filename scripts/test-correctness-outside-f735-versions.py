#!/usr/bin/env python3
"""F735 GNU inherited marker versions: runtime, symbol identities and ownership."""
from pathlib import Path
import os
import subprocess
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()


class InheritedVersions(Audit):
    def setUp(self):
        super().setUp()
        for mode in ['bald', 'ld.lld']:
            directory = self.root / ('driver-' + mode); directory.mkdir()
            (directory / ('ld.lld' if mode == 'ld.lld' else 'ld')).symlink_to(self.binary)
        self.provider('default')
        (self.root / 'main.c').write_text('''#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
int __attribute__((used,section("wsec"))) executable_value=6;
static long val(void *p){return (uintptr_t)p<65536?(long)(uintptr_t)p:*(int *)p;}
int main(void){void*p=dlsym(RTLD_DEFAULT,"provided"),*q=dlvsym(RTLD_DEFAULT,"provided","V1");
void*a=dlsym(RTLD_DEFAULT,"__start_wsec"),*b=dlvsym(RTLD_DEFAULT,"__start_wsec","V1");
int(*f)(void)=(int(*)(void))dlsym(RTLD_DEFAULT,"provider_get");
printf("%ld %ld %ld %ld %d %ld %ld\\n",val(p),val(q),val(a),val(b),f?f():-2,val(dlvsym(RTLD_DEFAULT,"provided","V2")),val(dlvsym(RTLD_DEFAULT,"__start_wsec","V2")));return executable_value==6?0:2;}
''')
        self.checked(['gcc', '-c', '-fPIE', self.root / 'main.c', '-o', self.root / 'main.o'])
        (self.root / 'provide.ld').write_text('PROVIDE(provided = 0x1234);')

    def provider(self, kind):
        versioned = kind != 'plain'; suffix = '@@V2' if kind == 'default-v2' else '@@V1' if kind == 'default' else '@V1'
        aliases = ''.join('.symver ' + original + ',' + name + suffix + '\n' for original, name in
                          [('provided_impl', 'provided'), ('marker_begin', '__start_wsec'), ('marker_end', '__stop_wsec')]) if versioned else ''
        names = ('provided_impl', 'marker_begin', 'marker_end') if versioned else ('provided', '__start_wsec', '__stop_wsec')
        requested = ''
        target = 'provided_impl' if kind == 'nondefault' else 'provided'
        self.obj('provider', '.data\n.globl ' + names[0] + '\n' + names[0] + ': .quad 9\n.section wsec,"aw"\n.globl ' + ','.join(names[1:]) + '\n' + names[1] + ': .long 5\n' + names[2] + ':\n' + aliases + requested + '.text\n.globl provider_get\n.type provider_get,@function\nprovider_get: mov ' + target + '@GOTPCREL(%rip),%rax; cmp $65536,%rax; jb 1f; mov (%rax),%eax; ret\n1: mov $-1,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
        (self.root / 'library.map').write_text(('V2' if kind == 'default-v2' else 'V1') + ' { global: provided; __start_wsec; __stop_wsec; provider_get; local: *; };')
        self.checked(['ld', '-shared', self.root / 'provider.o', *(['--version-script=' + str(self.root / 'library.map')] if versioned else []), '-soname', 'libversion.so', '-o', self.root / 'libversion.so'])

    def link_gcc(self, mode, keep=True, flags=(), extra=(), reference=False, retained=False, allow_rejection=False, incremental=False, baseline=False, fresh=False):
        directory = self.root / ('baseline-' + mode if baseline else 'reference-' + mode if reference else 'driver-' + mode)
        driver_name = 'ld.lld' if mode == 'ld.lld' else 'ld'
        if reference or baseline:
            directory.mkdir(exist_ok=True)
            driver = directory / driver_name
            if not driver.exists():driver.symlink_to(Path(os.environ['BALD_F735_BASELINE']).resolve() if baseline else reference_lld(mode) if mode == 'ld.lld' else '/usr/bin/ld')
        banner = self.checked([directory / driver_name, '--version'])
        self.assertIn(b'LLD' if mode == 'ld.lld' else b'GNU ld', banner)
        image_directory = self.root / ('fresh-' + mode) if fresh else directory
        image_directory.mkdir(exist_ok=True)
        image = image_directory / ('image-' + str(keep))
        request = ['gcc', *(['-fuse-ld=lld'] if mode == 'ld.lld' else []), '-B' + str(directory) + '/',
                   self.root / 'main.o', *extra, self.root / 'provide.ld', '-Wl,--no-as-needed' if keep else '-Wl,--as-needed',
                   self.root / 'libversion.so', '-Wl,-rpath,' + str(self.root), '-ldl', *flags,
                   *(['-Wl,--no-fork,--threads=1'] if not reference else []),
                   *(['-Wl,--incremental,--stats'] if (retained or incremental) and not reference else []), '-o', image]
        result = subprocess.run(list(map(str, request)), cwd=self.root,
                                env=dict(os.environ, BALD_CACHE=str(self.root / ('cache-' + mode + '-' + str(keep))) if retained else 'off'),
                                capture_output=True, timeout=90)
        self.last_link_stderr = result.stderr
        if retained:
            print('[F735 retained ' + mode + '] ' + result.stderr.decode(errors='replace'))
        if allow_rejection and result.returncode != 0:
            self.assertIn(b'symbol not defined', result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def facts(self, image):
        parsed = elf(image); endian = parsed['endian']; strings = parsed['sections']['.dynstr'][1]
        def name(offset):return strings[offset:].split(b'\0', 1)[0].decode()
        definitions = {}; needs = {}
        data = parsed['sections'].get('.gnu.version_d', (None, b''))[1]
        at = 0
        while data:
            _, flags, index, _, _, aux, following = struct.unpack_from(endian + 'HHHHIII', data, at)
            definition = name(struct.unpack_from(endian + 'I', data, at + aux)[0])
            definitions[definition] = (flags, index)
            if not following:break
            at += following
        data = parsed['sections'].get('.gnu.version_r', (None, b''))[1]
        at = 0
        while data:
            _, count, file, aux, following = struct.unpack_from(endian + 'HHIII', data, at)
            entry = at + aux; versions = []
            for _ in range(count):
                _, _, _, version, step = struct.unpack_from(endian + 'IHHII', data, entry)
                versions.append(name(version));entry += step
            needs[name(file)] = sorted(versions)
            if not following:break
            at += following
        table = self.checked(['readelf', '--dyn-syms', '-W', image]).decode()
        symbols = {}
        for line in table.splitlines():
            row = line.split()
            if len(row) < 8 or not row[0][:-1].isdigit():continue
            symbol = row[7]; base = symbol.split('@')[0]
            if base in ['V1', 'V2']:symbol = base
            if base not in ['provided', '__start_wsec', '__stop_wsec', 'V1', 'V2']:continue
            value = int(row[1], 16)
            if base in ['__start_wsec', '__stop_wsec'] and row[6] != 'UND':
                value -= parsed['sections']['wsec'][0][3]
            details = (value, row[3], row[4], row[5], row[6] if row[6] in ['ABS', 'UND'] else 'section', int(row[2]))
            if base in ['V1', 'V2']:
                versions = parsed['sections'].get('.gnu.version', (None, b''))[1]
                index = struct.unpack_from(endian + 'H', versions, int(row[0][:-1]) * 2)[0] & 0x7fff
                details += (next((name for name, (_, own) in definitions.items() if own == index), None),)
            symbols[symbol] = details
        ordinary = self.checked(['readelf', '--syms', '-W', image]).decode()
        for symbol, details in symbols.items():
            if symbol not in ['V1', 'V2'] or details[4] != 'ABS':continue
            matches = [line.split() for line in ordinary.splitlines() if len(line.split()) == 8 and line.split()[7].split('@')[0] == symbol]
            self.assertGreaterEqual(len(matches), 2, (symbol, ordinary))
            for row in matches:
                self.assertEqual((int(row[1], 16), row[3], row[4], row[5], row[6], int(row[2])), details[:6])
        output = self.tool([image]);self.assertEqual(output.returncode, 0, output.stderr)
        return symbols, sorted(definitions), needs, output.stdout

    def compare(self, mode, keep=True, flags=(), extra=(), retained=False, candidate_flags=()):
        allow_rejection = mode == 'ld.lld' and any('--version-script' in flag for flag in flags)
        reference_image = self.link_gcc(mode, keep, flags, extra, True, allow_rejection=allow_rejection)
        candidate_image = self.link_gcc(mode, keep, [*flags, *candidate_flags], extra, False, retained, allow_rejection)
        if reference_image is None:
            if candidate_image is None:return None
            # The frozen baseline accepts this invalid LLD script. The GNU
            # inheritance repair must not be credited with fixing that separate
            # pre-existing strict-version validation gap.
            candidate = self.facts(candidate_image)
            if os.environ.get('BALD_F735_BASELINE'):
                old = self.link_gcc(mode, keep, flags, extra, baseline=True)
                self.assertEqual(candidate, self.facts(old))
            else:
                self.assertIn('__start_wsec', candidate[0])
                self.assertNotIn('__start_wsec@@V1', candidate[0])
                self.assertEqual(list(map(int, candidate[3].split()))[2:4], [6, 5])
            print('[BASELINE-KNOWN LLD STRICT-VERSION SPLIT]', flags, candidate)
            return candidate
        self.assertIsNotNone(candidate_image)
        reference = self.facts(reference_image)
        candidate = self.facts(candidate_image)
        if retained:
            before = candidate_image.read_bytes()
            unchanged = self.link_gcc(mode, keep, [*flags, *candidate_flags], extra, False, True, allow_rejection)
            self.assertIn(b'null-link:', self.last_link_stderr)
            self.assertEqual(before, unchanged.read_bytes())
            fresh = self.link_gcc(mode, keep, [*flags, *candidate_flags], extra, False, False, allow_rejection, True, fresh=True)
            self.assertEqual(before, fresh.read_bytes(), (mode, 'retained/fresh bytes'))
        self.assertEqual(candidate, reference, (mode, keep, flags, extra))
        return candidate

    def test_default_plain_nondefault_kept_and_dropped(self):
        for kind in ['plain', 'default', 'nondefault']:
            self.provider(kind)
            for mode in ['bald', 'ld.lld']:
                for keep in [True, False]:
                    with self.subTest(kind=kind, mode=mode, keep=keep):
                        facts = self.compare(mode, keep)
                        if kind == 'default' and mode == 'bald' and keep:
                            self.assertEqual(facts[3], b'9 9 6 6 9 0 0\n')
                            self.assertIn('V1', facts[1]);self.assertNotIn('libversion.so', facts[2])
                            self.assertEqual(facts[0]['V1'], (0, 'OBJECT', 'GLOBAL', 'DEFAULT', 'ABS', 0, 'V1'))

    def test_explicit_export_and_version_script_precedence(self):
        for node, local in [('V1', False), ('V2', False), ('V2', True)]:
            version = self.root / 'own.map';version.write_text(node + ' { global: __start_wsec; __stop_wsec;' + (' local: *;' if local else '') + ' };')
            for mode in ['bald', 'ld.lld']:
                for flags in [[], ['-Wl,-E'], ['-Wl,--version-script=' + str(version)], ['-Wl,-E,--version-script=' + str(version)]]:
                    with self.subTest(node=node, mode=mode, flags=flags):self.compare(mode, flags=flags)

    def test_regular_strong_weak_forced_and_explicit_assignments(self):
        for declaration in ['.globl provided', '.weak provided', '.globl V1', '.globl provider_get']:
            obj = self.obj('declaration', declaration + '\n.section .note.GNU-stack,"",@progbits\n')
            for mode in ['bald', 'ld.lld']:
                with self.subTest(declaration=declaration, mode=mode):
                    facts = self.compare(mode, extra=[obj])
                    if declaration == '.globl provider_get':
                        self.assertIn('V1', facts[2]['libversion.so'])
        for mode in ['bald', 'ld.lld']:
            self.compare(mode, flags=['-Wl,-u,provided'])
            self.compare(mode, flags=['-Wl,--defsym,V1=99'])
            (self.root / 'provide.ld').write_text('provided = 0x1234;')
            self.compare(mode)

    def test_version_node_regular_definition_collisions_and_weak_types(self):
        for kind, section, body in [('object', '.data', '.quad 77'), ('function', '.text', 'ret')]:
            for weak in [False, True]:
                obj = self.obj('node-collision', section + '\n' + ('.weak V1' if weak else '.globl V1') + '\n.type V1,@' + kind + '\nV1: ' + body + '\n.size V1,.-V1\n.section .note.GNU-stack,"",@progbits\n')
                if weak:
                    self.compare('bald', extra=[obj])
                else:
                    for reference in [True, False]:
                        with self.subTest(kind=kind, reference=reference):
                            directory = self.root / ('collision-' + str(reference));directory.mkdir(exist_ok=True)
                            driver = directory / 'ld'
                            if not driver.exists():driver.symlink_to('/usr/bin/ld' if reference else self.binary)
                            result = self.tool(['gcc', '-B' + str(directory) + '/', self.root / 'main.o', obj,
                                                self.root / 'provide.ld', '-Wl,--no-as-needed', self.root / 'libversion.so',
                                                '-Wl,-rpath,' + str(self.root), '-ldl', '-o', directory / 'image'])
                            self.assertNotEqual(result.returncode, 0, result.stderr)
                            self.assertIn(b'V1', result.stderr)
                            self.assertTrue(b'multiple definition' in result.stderr or b'duplicate symbol' in result.stderr, result.stderr)

    def test_forced_full_prepare_restores_original_version_node_demand(self):
        obj = self.obj('retry', '.globl V1\n.section .text.retry.a,"ax"\n.globl retry\nretry: jmp retry_next\n.section .text.retry.b,"ax"\n.globl retry_next\nretry_next: ret\n.section .note.GNU-stack,"",@progbits\n')
        facts = self.compare('bald', keep=False, extra=[obj], candidate_flags=['-Wl,--optimize-bb-jumps'])
        self.assertEqual(facts[3], b'9 9 6 6 9 0 0\n')
        image = self.root / 'driver-bald' / 'image-False'
        symbols = {}
        for row in self.checked(['nm', '-n', image]).decode().splitlines():
            fields = row.split()
            if len(fields) == 3 and fields[2] in ['retry', 'retry_next']:
                symbols[fields[2]] = int(fields[0], 16)
        self.assertEqual(symbols['retry_next'] - symbols['retry'], 0)

    def test_GC_and_retained_default_version_transitions(self):
        for kind in ['default', 'default', 'default-v2', 'default-v2', 'nondefault', 'plain', 'default']:
            self.provider(kind)
            for mode in ['bald', 'ld.lld']:
                for keep in [True, False]:
                    with self.subTest(kind=kind, mode=mode, keep=keep):
                        self.compare(mode, keep=keep, flags=['-Wl,--gc-sections'], retained=True)


if __name__ == '__main__':
    unittest.main()
