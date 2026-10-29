#!/usr/bin/env python3
"""F1267: GNU selective-export GC roots follow actual dynamic output presence."""
from pathlib import Path
import signal
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


class ExportGc(Audit):
    machine = []

    def link(self, flavor, objects, flags=(), **kwargs):
        return super().link(flavor, objects, [*self.machine, *flags], **kwargs)

    def fixture(self, bits, needed=False, common=False, hidden=False):
        self.machine = ['-m', 'elf_i386'] if bits == 32 else []
        target = 'x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu'
        exit_code = 'mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else 'mov $1,%eax; mov $7,%ebx; int $0x80'
        entry = self.obj('entry' + str(bits), '.text\n.globl _start\n_start: ' +
                         ('call imported@PLT; ' if needed else '') + exit_code +
                         '\n.section .note.GNU-stack,"",@progbits\n', target=target)
        declaration = '.comm gc,8,8\n' if common else '.section .data.gc,"aw"\n.globl gc\n.type gc,@object\ngc: .quad 17\n'
        export = self.obj('export' + str(bits), ('.hidden gc\n' if hidden else '') + declaration, target=target)
        return entry, export

    def reference(self, flavor, objects, flags):
        result, path = self.link(flavor, objects, flags, reference=True, output='reference')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        image = Elf(path)
        facts = ('gc' in image.symbols(), 'gc' in image.symbols(True), '.dynamic' in image.sections,
                 image.section_bytes(image.sections['.interp']) if '.interp' in image.sections else None,
                 sum(segment[0] == 3 for segment in image.segments))
        return facts

    def verify(self, flavor, objects, flags, expected, executable=True):
        result, path = self.link(flavor, objects, flags)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        image = Elf(path)
        actual = ('gc' in image.symbols(), 'gc' in image.symbols(True), '.dynamic' in image.sections,
                  image.section_bytes(image.sections['.interp']) if '.interp' in image.sections else None,
                  sum(segment[0] == 3 for segment in image.segments))
        self.assertEqual(actual, expected, (flavor, flags))
        if executable:
            reference_run = self.tool([self.root / 'reference'])
            if reference_run.returncode != 7:
                # LLD permits PT_INTERP without PT_DYNAMIC. Glibc's loader
                # cannot start that shape, although a freestanding loader can.
                self.assertEqual(flavor, 'ld.lld')
                self.assertEqual(reference_run.returncode, -signal.SIGSEGV)
                self.assertFalse(expected[2])
                self.assertIn(expected[3], [b'/lib/ld-linux.so.2\0', b'/lib64/ld-linux-x86-64.so.2\0'])
                self.assertEqual(expected[4], 1)
            self.assertEqual(self.tool([path]).returncode, reference_run.returncode)
        self.compare(flavor, objects, flags)
        _, route = self.compare(flavor, objects, flags)
        self.assertIn('null-link:', route)

    def custom_interpreter(self, bits, marker):
        # An ET_EXEC loader in a disjoint image range writes a marker, scans
        # argv/envp to AT_ENTRY, and jumps to the original program entry point.
        if bits == 64:
            body = f"""push ${ord(marker)}
mov $1,%eax; mov $2,%edi; mov %rsp,%rsi; mov $1,%edx; syscall
add $8,%rsp
mov (%rsp),%rax; lea 16(%rsp,%rax,8),%rax
1: cmpq $0,(%rax); lea 8(%rax),%rax; jne 1b
2: cmpq $9,(%rax); je 3f
add $16,%rax; cmpq $0,(%rax); jne 2b
mov $60,%eax; mov $99,%edi; syscall
3: xor %edx,%edx; jmp *8(%rax)
"""
        else:
            body = f"""push ${ord(marker)}
mov $4,%eax; mov $2,%ebx; mov %esp,%ecx; mov $1,%edx; int $0x80
add $4,%esp
mov (%esp),%eax; lea 8(%esp,%eax,4),%eax
1: cmpl $0,(%eax); lea 4(%eax),%eax; jne 1b
2: cmpl $9,(%eax); je 3f
add $8,%eax; cmpl $0,(%eax); jne 2b
mov $1,%eax; mov $99,%ebx; int $0x80
3: xor %edx,%edx; jmp *4(%eax)
"""
        obj = self.obj('loader' + str(bits) + marker,
                       '.text\n.globl _start\n_start:\n' + body + '.section .note.GNU-stack,"",@progbits\n',
                       target='x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu')
        result, path = self.link('ld.lld', [obj], ['-static', '-e', '_start', '--image-base=0x10000000'],
                                 reference=True, output='loader' + str(bits) + marker)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertNotIn('.dynamic', Elf(path).sections)
        self.assertNotIn('.interp', Elf(path).sections)
        return path

    def test_f1267_dynamic_export_roots_follow_loader_metadata(self):
        for bits in [32, 64]:
            entry, export = self.fixture(bits)
            target = 'x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu'
            provider = self.obj('provider' + str(bits), '.text\n.globl imported\n.type imported,@function\nimported: ret\n', target=target)
            empty = self.obj('empty' + str(bits), '.text\nnop\n', target=target)
            libraries = {}
            for name, obj in [('provider', provider), ('empty', empty)]:
                result, library = self.link('bald', [obj], ['-shared', '-soname', 'lib' + name + '.so'], reference=True, output='lib' + name + '.so')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                libraries[name] = library
            listing = self.root / 'exports.list'
            listing.write_text('{ gc; };')
            selectors = [['--export-dynamic-symbol=gc'], ['--export-dynamic-symbol=gc*'],
                         ['--dynamic-list=' + str(listing)], ['-E'], ['--gc-keep-exported']]
            interp = '/lib64/ld-linux-x86-64.so.2' if bits == 64 else '/lib/ld-linux.so.2'
            cases = [([], []), (['-static'], []), (['-dynamic-linker', interp], []),
                     (['--no-dynamic-linker'], []), (['-static', '--no-dynamic-linker'], []),
                     (['-pie', '--no-dynamic-linker'], []), (['-pie', '-dynamic-linker', interp], []),
                     (['-shared'], []), (['-dynamic-linker', interp], [libraries['empty']]),
                     (['--as-needed', '-dynamic-linker', interp], [libraries['empty']]),
                     (['--as-needed', '-dynamic-linker', interp], [libraries['provider']])]
            for common in [False, True]:
                for flags, dsos in cases:
                    needed = dsos == [libraries['provider']]
                    entry, export = self.fixture(bits, needed=needed, common=common)
                    for selector in selectors:
                        for flavor in ['bald', 'ld.lld']:
                            if flavor == 'ld.lld' and selector == ['--gc-keep-exported']:
                                continue
                            options = ['--gc-sections', '-e', '_start', *flags, *selector,
                                       '-rpath', str(self.root)]
                            original = options
                            if flags == ['-pie', '--no-dynamic-linker']:
                                original = [option for option in options if option != '--no-dynamic-linker']
                            elif dsos and '-dynamic-linker' in options:
                                at = options.index('-dynamic-linker')
                                original = options[:at] + options[at + 2:]
                            # GNU's toolchain default path can be /usr/lib/libc.so.1,
                            # unlike Bald's Linux ABI default. Explicit loader policy
                            # makes execution portable; preserve every original GC,
                            # dynsym and dynamic-table expectation independently.
                            previous = self.reference(flavor, [entry, export, *dsos], original)
                            expected = self.reference(flavor, [entry, export, *dsos], options)
                            self.assertEqual(expected[:3], previous[:3])
                            if not REFERENCE_ONLY:
                                self.verify(flavor, [entry, export, *dsos], options, expected,
                                            executable=flags != ['-shared'])
            # Hidden symbols stay unexported; explicit -u and --gc-keep-exported
            # retain their independent policies, including in static outputs.
            for hidden in [False, True]:
                entry, export = self.fixture(bits, hidden=hidden)
                for flags in [['--export-dynamic-symbol=gc'], ['--export-dynamic-symbol=gc', '-u', 'gc'],
                              ['--export-dynamic-symbol=gc', '--gc-keep-exported']]:
                    options = ['--gc-sections', '-e', '_start', *flags]
                    expected = self.reference('bald', [entry, export], options)
                    if not REFERENCE_ONLY:
                        self.verify('bald', [entry, export], options, expected)
            # Relocatable outputs have no dynamic export roots. Explicit GNU
            # --gc-keep-exported remains independent of loader metadata.
            entry, export = self.fixture(bits)
            for flavor in ['bald', 'ld.lld']:
                for selector in selectors:
                    if flavor == 'ld.lld' and selector in [['-E'], ['--gc-keep-exported']]:
                        continue
                    flags = ['-r', '--gc-sections', '-u', '_start', *selector]
                    expected = self.reference(flavor, [entry, export], flags)
                    self.assertEqual(expected[0], selector == ['--gc-keep-exported'])
                    if not REFERENCE_ONLY:
                        self.verify(flavor, [entry, export], flags, expected, executable=False)
            # A real static loader makes the independent interpreter path
            # executable. Distinct loader paths/markers expose stale payloads,
            # and verify() checks retained/fresh bytes plus actual null routes.
            entry, export = self.fixture(bits)
            loaders = {marker: self.custom_interpreter(bits, marker) for marker in ['I', 'J']}
            for pie in [False, True]:
                for marker in ['I', 'J', 'I']:
                    loader = loaders[marker]
                    flags = [*(['-pie'] if pie else []), '--gc-sections', '-e', '_start', '--export-dynamic-symbol=gc',
                             '-dynamic-linker', str(loader)]
                    expected = self.reference('ld.lld', [entry, export], flags)
                    self.assertEqual(expected[2], pie)
                    self.assertEqual(expected[3], str(loader).encode() + b'\0')
                    self.assertEqual(expected[4], 1)
                    result = self.tool([self.root / 'reference'])
                    self.assertEqual((result.returncode, result.stderr), (7, marker.encode()))
                    if not REFERENCE_ONLY:
                        self.verify('ld.lld', [entry, export], flags, expected)
                        result = self.tool([self.root / 'out'])
                        self.assertEqual((result.returncode, result.stderr), (7, marker.encode()))

            if not REFERENCE_ONLY:
                # The same retained output must follow changes in dependency
                # presence, then return through a real null link after each edit.
                entry, export = self.fixture(bits)
                for dsos in [[], [libraries['empty']], [], [libraries['empty']]]:
                    original = ['--gc-sections', '--export-dynamic-symbol=gc', '-e', '_start', '-rpath', str(self.root)]
                    previous = self.reference('bald', [entry, export, *dsos], original)
                    flags = [*original, '-dynamic-linker', interp]
                    expected = self.reference('bald', [entry, export, *dsos], flags)
                    self.assertEqual(expected[:3], previous[:3])
                    self.verify('bald', [entry, export, *dsos], flags, expected)


if __name__ == '__main__':
    unittest.main()
