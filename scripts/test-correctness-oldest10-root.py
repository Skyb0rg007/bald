#!/usr/bin/env python3
"""GNU static GOT loading and LLD explicit-version alias regression oracles."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld

p = argparse.ArgumentParser(add_help=False)
p.add_argument('--binaries', type=Path, required=True)
p.add_argument('--frontend', choices=['native', 'universal'], required=True)
p.add_argument('--reference-only', action='store_true')
a, rest = p.parse_known_args()
sys.argv = [sys.argv[0], *rest]

ARCHES = {
    'arm': ('armv7a-linux-gnueabihf', 'armelf_linux_eabi', 'aarch64-linux-gnu-ld',
            'qemu-arm-static', '.syntax unified\n.arm\n.globl _start\n_start:bl get\nmov r7,#1\nsvc #0\n'),
    'thumb': ('thumbv7a-linux-gnueabihf', 'armelf_linux_eabi', 'aarch64-linux-gnu-ld',
              'qemu-arm-static', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:bl get\nmov r7,#1\nsvc #0\n'),
    'aarch64': ('aarch64-linux-gnu', 'aarch64linux', 'aarch64-linux-gnu-ld',
                'qemu-aarch64-static', '.globl _start\n_start:bl get\nmov x8,#93\nsvc #0\n'),
    'riscv64': ('riscv64-linux-gnu', 'elf64lriscv', 'riscv64-linux-gnu-ld',
                'qemu-riscv64-static', '.globl _start\n_start:call get\nli a7,93\necall\n'),
    'x86_64': ('x86_64-linux-gnu', 'elf_x86_64', 'ld', None,
               '.globl _start\n_start:call get\nmov %eax,%edi\nmov $60,%eax\nsyscall\n'),
}


class Roots(Audit):
    binary = a.binaries.resolve() / ('bald-elf' if a.frontend == 'native' else 'bald')

    def tool(self, command, cache=False):
        result = super().tool(command, cache)
        if os.environ.get('BALD_OLDEST10_ROOT_RECEIPTS'):
            with open(os.environ['BALD_OLDEST10_ROOT_RECEIPTS'], 'a') as f:
                f.write(json.dumps({'test': self.id(), 'cwd': str(self.root),
                                   'command': list(map(str, command)), 'status': result.returncode,
                                   'stdout': result.stdout.decode(errors='replace'),
                                   'stderr': result.stderr.decode(errors='replace')}) + '\n')
        return result

    def arms(self):
        return [True] if a.reference_only else [True, False]

    def c(self, name, text, target='x86_64-linux-gnu'):
        source = self.root / (name + '.c')
        source.write_text(text)
        obj = source.with_suffix('.o')
        self.checked(['clang-18', '--target=' + target, '-fPIC', '-O1', '-ffreestanding',
                      '-fno-asynchronous-unwind-tables', '-c', source, '-o', obj])
        return obj

    def cross_link(self, arch, objects, flags, reference, flavor='gnu', output='out', warm=False):
        target, emulation, gnu, runner, start = ARCHES[arch]
        flags = ['--no-relax', *flags]
        if reference:
            driver = gnu if flavor == 'gnu' else reference_lld('ld.lld')
            destination = self.root / ('reference-' + output)
            result = self.tool([driver, '-m', emulation, '-static', *flags, *objects,
                                '-o', destination])
        else:
            result, destination = self.link('bald' if flavor == 'gnu' else 'ld.lld', objects,
                                            ['-m', emulation, '-static', *flags], output=output,
                                            warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        decoded = Elf(destination)
        for kind, permissions, offset, virtual, physical, filesz, memsz, align in decoded.segments:
            if kind == 1 and not permissions & 2:
                self.assertEqual(filesz, memsz, (arch, flags, decoded.segments))
        command = [runner, destination] if runner else [destination]
        run = self.tool(command)
        self.assertEqual(run.returncode, 42, (arch, flags, run.stderr.decode(errors='replace')))
        return decoded, destination, result

    def test_F1301_static_script_GOT_is_writable_and_loadable(self):
        for arch, (target, emulation, gnu, runner, start) in ARCHES.items():
            data = self.c('data-' + arch, 'extern int pv; int pt=21; int get(void){return pv+pt;}', target)
            entry = self.obj('start-' + arch, start + '.section .note.GNU-stack,"",%progbits\n', target)
            objects = [entry, data]
            for text in ['PROVIDE(pv = pt);', 'pv = pt;',
                         'SECTIONS { extra = 7; } INSERT AFTER .text; pv = pt;']:
                script = self.root / 'assign.ld'
                script.write_text(text)
                for reference in self.arms():
                    image, _, _ = self.cross_link(arch, objects, [script], reference)
                    self.assertTrue(image.sections['.got'][2] & 1, (arch, text))
            # Existing command-line and LLD paths remain loadable.
            for flavor in ['gnu', 'lld']:
                for reference in self.arms():
                    self.cross_link(arch, objects, ['--defsym=pv=pt'], reference, flavor)

    def test_F1301_retained_script_edits_match_fresh_and_actual_null(self):
        if a.reference_only:
            self.skipTest('candidate cache-route witness')
        arch = 'arm'
        target, _, _, _, start = ARCHES[arch]
        source = 'extern int pv; int pt=21; int get(void){return pv+pt;}'
        obj = self.c('data', source, target)
        entry = self.obj('start', start + '.section .note.GNU-stack,"",%progbits\n', target)
        script = self.root / 'assign.ld'
        script.write_text('PROVIDE(pv = pt);')
        flags = ['-m', 'armelf_linux_eabi', '-static', script]
        output, _ = self.compare('bald', [entry, obj], flags)
        self.assertEqual(self.tool(['qemu-arm-static', output]).returncode, 42)
        self.compare('bald', [entry, obj], flags)
        self.assertIn('null-link:', self.routes[-1]['stderr'])
        script.write_text('pv = pt + 0;')
        output, _ = self.compare('bald', [entry, obj], flags)
        self.assertEqual(self.tool(['qemu-arm-static', output]).returncode, 42)
        self.compare('bald', [entry, obj], flags)
        self.assertIn('null-link:', self.routes[-1]['stderr'])

    def test_F1304_explicit_versions_include_referenced_plain_alias(self):
        ref = self.obj('reference', '.text\n.globl use\n.type use,@function\nuse:jmp foo@PLT\n.section .note.GNU-stack,"",@progbits\n')
        script = self.root / 'versions.map'
        script.write_text('V1 { global: foo; }; V2 { global: foo; } V1;')
        for suffix in ['@@V2', '@@@V2']:
            for hidden in [False, True]:
                source = '.text\n.globl foo_impl\n.type foo_impl,@function\nfoo_impl:mov $42,%eax;ret\n.symver foo_impl,foo' + suffix + '\n'
                if hidden:
                    source += '.hidden foo_impl\n'
                obj = self.obj('definition', source + '.section .note.GNU-stack,"",@progbits\n')
                for objects in [[obj, ref], [ref, obj]]:
                    for strict in [[], ['--no-undefined-version']]:
                        for reference in self.arms():
                            result, output = self.link('ld.lld', objects, ['-shared', '--fatal-warnings',
                                                      '--version-script=' + str(script), *strict], reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                            self.assertNotIn(b'attempt to reassign', result.stderr)
                            symbols = self.checked(['readelf', '--dyn-syms', '--wide', output])
                            if not hidden:
                                self.assertIn(b'foo@@V2', symbols)
        # An ordinary or command-line definition still receives normal warnings.
        plain = self.obj('plain', '.text\n.globl foo\nfoo:ret\n.section .note.GNU-stack,"",@progbits\n')
        for objects, flags in [([plain], []), ([ref], ['--defsym=foo=42'])]:
            for reference in self.arms():
                result, _ = self.link('ld.lld', objects, ['-shared', '--fatal-warnings',
                                      '--version-script=' + str(script), *flags], reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'attempt to reassign', result.stderr)
        # Choosing a stronger plain body still retains the default version's
        # identity, rather than applying the first version-script node to it.
        weak = self.obj('weak-version', '.text\n.weak impl\n.type impl,@function\nimpl:mov $17,%eax;ret\n.symver impl,foo@@V2\n.section .note.GNU-stack,"",@progbits\n')
        strong = self.obj('strong-body', '.text\n.globl foo\n.type foo,@function\nfoo:mov $42,%eax;ret\n.section .note.GNU-stack,"",@progbits\n')
        for objects in [[weak, strong, ref], [strong, weak, ref]]:
            for reference in self.arms():
                result, output = self.link('ld.lld', objects, ['-shared', '--fatal-warnings',
                                          '--version-script=' + str(script)], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                symbols = self.checked(['readelf', '--dyn-syms', '--wide', output])
                self.assertIn(b'foo@@V2', symbols)
                self.assertNotIn(b'foo@@V1', symbols)

    def test_F1304_runtime_retained_version_script_changes(self):
        if a.reference_only:
            self.skipTest('candidate retained/fresh/null witness')
        obj = self.obj('definition', '.text\n.globl foo_impl\n.type foo_impl,@function\nfoo_impl:mov $42,%eax;ret\n.symver foo_impl,foo@@V2\n.section .note.GNU-stack,"",@progbits\n')
        ref = self.obj('reference', '.text\n.globl use\n.type use,@function\nuse:jmp foo@PLT\n.section .note.GNU-stack,"",@progbits\n')
        script = self.root / 'versions.map'
        script.write_text('V1 { global: foo; }; V2 { global: foo; } V1;')
        flags = ['-shared', '--fatal-warnings', '--version-script=' + str(script)]
        output, _ = self.compare('ld.lld', [obj, ref], flags)
        client = self.root / 'main.c'
        client.write_text('int use(void); int main(void){return use();}')
        self.checked(['gcc', client, output, '-Wl,-rpath,' + str(self.root), '-o', self.root / 'run'])
        self.assertEqual(self.tool([self.root / 'run']).returncode, 42)
        self.compare('ld.lld', [obj, ref], flags)
        self.assertIn('null-link:', self.routes[-1]['stderr'])
        script.write_text('V0 {}; V1 { global: foo; } V0; V2 { global: foo; } V1;')
        self.compare('ld.lld', [obj, ref], flags)
        self.assertEqual(self.tool([self.root / 'run']).returncode, 42)
        self.compare('ld.lld', [obj, ref], flags)
        self.assertIn('null-link:', self.routes[-1]['stderr'])


if __name__ == '__main__':
    unittest.main()
