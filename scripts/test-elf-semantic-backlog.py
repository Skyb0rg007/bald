#!/usr/bin/env -S uv run --managed-python --script
"""F1-F10: driver-specific ELF contracts, using real objects and pinned LLD."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
REFERENCE = reference_lld('ld.lld')
READELF = shutil.which('readelf') or shutil.which('llvm-readelf') or 'readelf'


class Contracts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-semantic-contracts-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'ld.lld').symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def run_tool(self, args, success=True):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}:\n{result.stderr}')
        return result

    def obj(self, name, source, target='x86_64-linux-gnu'):
        (self.root / f'{name}.s').write_text(source)
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def link(self, linker, name, *args, success=True):
        return self.run_tool([linker, '-o', name, *args], success)

    def read(self, name, *args):
        return self.run_tool([READELF, *args, name]).stdout

    def test_F3_start_stop_defaults_and_overrides(self):
        obj = self.obj('markers', '.text\n.globl _start\n_start: lea __start_items(%rip),%rax\n'
                       'lea __stop_items(%rip),%rax\nret\n.section items,"a"\n.quad 17\n')
        for lld, flags, live in [(True, [], False), (True, ['-z', 'nostart-stop-gc'], True),
                                 (False, [], True), (False, ['-z', 'start-stop-gc'], False),
                                 (True, ['-z', 'start-stop-gc', '-z', 'nostart-stop-gc'], True),
                                 (True, ['-z', 'nostart-stop-gc', '-z', 'start-stop-gc'], False)]:
            with self.subTest(lld=lld, flags=flags):
                candidate = self.root / 'ld.lld' if lld else BINARY
                result = self.link(candidate, 'image', '--gc-sections', obj, *flags, success=False)
                self.assertEqual(result.returncode == 0, live, result.stderr)
                if live:
                    self.assertIn('items', self.read('image', '-SW'))
                else:
                    self.assertIn('__start_items', result.stderr)
        # An independently rooted section supplies valid markers in LLD mode too.
        self.link(self.root / 'ld.lld', 'image', '--gc-sections', '-u', 'keep',
                  self.obj('kept', '.text\n.globl _start\n_start: lea __start_items(%rip),%rax\nret\n'
                           '.section items,"a"\n.globl keep\nkeep: .quad 17\n'))

    def test_F5_wrap_extracts_unreferenced_wrapper(self):
        main = self.obj('main', '.text\n.globl _start\n_start: ret\n')
        wrapper = self.obj('wrapper', '.text\n.globl __wrap_foo\n__wrap_foo: ret\n')
        original = self.obj('original', '.text\n.globl foo\nfoo: ret\n')
        self.run_tool(['ar', 'rcs', 'wrapper.a', original, wrapper])
        for partial in [False, True]:
            for linker, retained in [(REFERENCE, True), (self.root / 'ld.lld', True), (BINARY, False)]:
                with self.subTest(linker=str(linker), partial=partial):
                    self.link(linker, 'image', *(['-r'] if partial else []),
                              '--wrap=foo', main, 'wrapper.a')
                    self.assertEqual('__wrap_foo' in self.read('image', '-sW'), retained)
        self.run_tool(['ar', 'rcs', 'wrapper-only.a', wrapper])
        for inputs, retained in [([main, 'wrapper-only.a'], False),
                                 ([main, original, 'wrapper-only.a'], True)]:
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'image', '--wrap=foo', *inputs)
                self.assertEqual('__wrap_foo' in self.read('image', '-sW'), retained)
        for linker in [REFERENCE, self.root / 'ld.lld']:
            self.link(linker, 'image', '--gc-sections', '-u', 'foo', '--wrap=foo', main, 'wrapper.a')
            symbols = self.read('image', '-sW')
            self.assertIn('__wrap_foo', symbols)
            self.assertNotRegex(symbols, r'\bfoo\s*$')
        for root, kept in [('foo', '__wrap_foo'), ('__real_foo', 'foo')]:
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'image', '--gc-sections', '-u', root, '--wrap=foo', main, 'wrapper.a')
                self.assertRegex(self.read('image', '-sW'), r'(?m)\b' + kept + r'\s*$')
        for linker in [REFERENCE, self.root / 'ld.lld']:
            self.link(linker, 'image', '--gc-sections', '-u', 'foo', '--wrap=foo', main, 'wrapper-only.a')
            self.assertIn('__wrap_foo', self.read('image', '-sW'))
        # Extraction does not turn the wrapper into a GC root.
        self.link(self.root / 'ld.lld', 'image', '--gc-sections', '--wrap=foo', main, 'wrapper.a')
        self.assertNotIn('__wrap_foo', self.read('image', '-sW'))
        # A missing wrapper is not made into an unresolved error.
        self.link(self.root / 'ld.lld', 'image', '--wrap=absent', main)

    def test_F1_export_list_interposition(self):
        obj = self.obj('provider', '.text\n.globl foo,probe\n.type foo,@function\n'
                       'foo: mov $7,%eax\nret\n.type probe,@function\nprobe: jmp foo@PLT\n')
        main = self.obj('interposer', '.text\n.globl foo,_start\n.type foo,@function\n'
                        'foo: mov $3,%eax\nret\n_start: call probe@PLT\nmov %eax,%edi\n'
                        'mov $60,%eax\nsyscall\n')
        (self.root / 'exports').write_text('{ foo; };\n')
        for flag in ['--export-dynamic-symbol=foo', '--export-dynamic-symbol-list=exports',
                     '--dynamic-list=exports']:
            for linker in [REFERENCE, self.root / 'ld.lld']:
                with self.subTest(flag=flag, linker=str(linker)):
                    self.link(linker, 'provider.so', '-shared', '-Bsymbolic', flag, obj)
                    self.assertIn('foo', self.read('provider.so', '-rW'))
                    symbolic = 'SYMBOLIC' in self.read('provider.so', '-dW')
                    self.assertTrue(symbolic)
                    if not Path('/lib64/ld-linux-x86-64.so.2').exists():
                        continue
                    self.link(REFERENCE, 'image', '--dynamic-linker', '/lib64/ld-linux-x86-64.so.2',
                              '-rpath', '$ORIGIN', main, 'provider.so')
                    result = self.run_tool([self.root / 'image'], success=False)
                    self.assertEqual(result.returncode, 7 if symbolic else 3)

    def test_F1_function_only_data_exemption(self):
        obj = self.obj('data', '.text\n.globl foo,probe\nfoo:ret\n'
                       'probe: mov data@GOTPCREL(%rip),%rax\nret\n.data\n'
                       '.globl data\n.type data,@object\ndata:.long 4\n')
        (self.root / 'exports').write_text('{ foo; };\n')
        for flag, preemptible in [('--export-dynamic-symbol=foo', True),
                                  ('--export-dynamic-symbol-list=exports', True),
                                  ('--dynamic-list=exports', False)]:
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'data.so', '-shared', '-Bsymbolic-functions', flag, obj)
                self.assertEqual('GLOB_DAT' in self.read('data.so', '-rW'), preemptible)

    def test_F4_version_wildcard_precedence(self):
        obj = self.obj('versioned', '.text\n.globl foo,foobar,exact\nfoo: ret\nfoobar: ret\nexact: ret\n')
        for script in ['V1 { global: foo*; exact; }; V2 { local: f*; };',
                       'V1 { local: f*; }; V2 { global: foo*; exact; };',
                       'V1 { global: foo*; exact; }; V2 { local: *; };']:
            (self.root / 'versions').write_text(script)
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'versioned.so', '-shared', '--version-script=versions', obj)
                names = self.read('versioned.so', '--dyn-syms', '-W')
                actual = {name for name in ['foo', 'foobar', 'exact']
                          if re.search(r'\b' + name + r'(?:@@V\d)?\s*$', names, re.M)}
                if linker == REFERENCE:
                    expected = actual
                else:
                    self.assertEqual(actual, expected, script)

    def test_F2_repeated_as_needed_order(self):
        first = self.obj('first', '.globl _start\n.text\n_start: call a@PLT\nret\n')
        for name in ['a', 'b']:
            obj = self.obj(name, f'.text\n.globl {name}\n.type {name},@function\n{name}: ret\n')
            self.link(REFERENCE, f'{name}.so', '-shared', '-soname', f'{name}.so', obj)
        for linker in [REFERENCE, self.root / 'ld.lld']:
            self.link(linker, 'image', '--as-needed', 'b.so', first, 'a.so', '--no-as-needed', 'b.so')
            needed = re.findall(r'Shared library: \[(.*?)\]', self.read('image', '-dW'))
            self.assertEqual(needed, ['b.so', 'a.so'])

    def test_F2_common_does_not_retain_lld_as_needed_provider(self):
        obj = self.obj('common-provider', '.text\n.globl foo\n.type foo,@function\nfoo:ret\n'
                       '.data\n.globl common\n.type common,@object\n.size common,4\ncommon:.long 9\n')
        self.link(REFERENCE, 'provider.so', '-shared', obj)
        main = self.obj('common-consumer', '.text\n.globl _start\n.weak foo\n'
                        '_start: mov foo@GOTPCREL(%rip),%rax\nret\n.comm common,4,4\n')
        for linker in [REFERENCE, self.root / 'ld.lld']:
            self.link(linker, 'image', '--as-needed', 'provider.so', main)
            self.assertNotIn('NEEDED', self.read('image', '-dW'))
            # A real strong request still retains the same library.
            self.link(linker, 'image', '--as-needed', '-u', 'foo', 'provider.so', main)
            self.assertIn('provider.so', self.read('image', '-dW'))

    def test_F10_undefined_import_types(self):
        observer = self.obj('observer', '.globl orphan,weak_orphan\n.type orphan,@function\n'
                            '.type weak_orphan,@function\n.text\n.globl anchor\nanchor: ret\n')
        self.link(REFERENCE, 'observer.so', '-shared', observer)
        main = self.obj('main', '.text\n.globl _start\n_start: mov weak_orphan@GOTPCREL(%rip),%rax\nret\n.globl orphan\n'
                        '.type orphan,@object\n.weak weak_orphan\n')
        for inputs in [('observer.so', main), (main, 'observer.so')]:
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'image', '--allow-shlib-undefined', *inputs)
                rows = self.read('image', '--dyn-syms', '-W')
                types = {m[1]: m[0] for m in re.findall(r'\b(FUNC|OBJECT|NOTYPE)\s+\w+\s+\w+\s+UND\s+(orphan|weak_orphan)\b', rows)}
                if linker == REFERENCE:
                    expected = types
                    self.assertEqual(expected, {'orphan': 'FUNC' if inputs[0] == 'observer.so' else 'OBJECT',
                                                'weak_orphan': 'FUNC' if inputs[0] == 'observer.so' else 'NOTYPE'})
                else:
                    self.assertEqual(types, expected, rows)

    def test_F10_dropped_provider_retains_weak_import_type(self):
        provider = self.obj('offered', '.text\n.globl foo\n.type foo,@function\nfoo:ret\n')
        self.link(REFERENCE, 'offered.so', '-shared', provider)
        main = self.obj('weak', '.text\n.globl _start\n.weak foo\n'
                        '_start: mov foo@GOTPCREL(%rip),%rax\nret\n')
        for linker in [REFERENCE, self.root / 'ld.lld']:
            self.link(linker, 'image', '--as-needed', 'offered.so', main)
            self.assertNotIn('NEEDED', self.read('image', '-dW'))
            self.assertRegex(self.read('image', '--dyn-syms', '-W'),
                             r'FUNC\s+WEAK\s+DEFAULT\s+UND\s+foo')

    def test_F6_lld_discarded_section_relocations(self):
        for arch in ['x86_64', 'aarch64', 'riscv64', 'loongarch64', 'powerpc64le']:
            source = ('.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\n'
                      'foo: .long 0\n.section .debug_info,"",@progbits\n.quad .text.foo+3\n')
            a = self.obj('a', source, f'{arch}-linux-gnu')
            b = self.obj('b', source, f'{arch}-linux-gnu')
            for linker in [REFERENCE, self.root / 'ld.lld']:
                self.link(linker, 'partial.o', '-r', a, b)
                rows = self.read('partial.o', '-rW')
                self.assertRegex(rows, r'0000000000000008\s+0+\s+R_\w+_NONE\s+3')
                # A second partial must preserve the neutralized addend too.
                self.link(linker, 'again.o', '-r', 'partial.o')
                self.assertRegex(self.read('again.o', '-rW'),
                                 r'0000000000000008\s+0+\s+R_\w+_NONE\s+3')

    def test_F7_gnu_keeps_discarded_comdat_local_debug_relocations(self):
        for arch, prefix in [('riscv64', 'RISCV'), ('loongarch64', 'LARCH')]:
            source = ('.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\n'
                      '.Lbegin:\nfoo: .long 0\n.Llocal: .long 0\n'
                      '.section .debug_info,"",@progbits\n.quad .Llocal+5\n'
                      f'.reloc .,R_{prefix}_ADD64,.Llocal\n'
                      f'.reloc .,R_{prefix}_SUB64,.Lbegin\n.quad 0\n')
            a = self.obj('a', source, f'{arch}-linux-gnu')
            b = self.obj('b', source, f'{arch}-linux-gnu')
            # Clang 18's LoongArch assembler folds temporary locals into the
            # section symbol. Both encodings must retain the same target.
            inputs = self.read(a, '-rW')
            target = (r'0*4\s+\.Llocal \+ 5' if '.Llocal' in inputs
                      else r'0+\s+\.text.foo \+ 9')
            relocation = rf'R_{prefix}_64\s+{target}'
            self.assertEqual(len(re.findall(relocation, inputs)), 1, inputs)
            self.link(BINARY, 'partial.o', '-r', a, b)
            rows = self.read('partial.o', '-rW')
            self.assertNotIn(f'R_{prefix}_NONE', rows)
            self.assertEqual(len(re.findall(f'R_{prefix}_64 ', rows)), 2, rows)
            self.assertEqual(len(re.findall(f'R_{prefix}_ADD64 ', rows)), 2, rows)
            self.assertEqual(len(re.findall(f'R_{prefix}_SUB64 ', rows)), 2, rows)
            self.assertEqual(len(re.findall(relocation, rows)), 2, rows)

    def test_F8_F9_canonical_plt_policy(self):
        for arch, call, ret in [('riscv64', 'call foo', 'ret'),
                                ('loongarch64', 'bl foo', 'jr $ra')]:
            provider = self.obj('provider', f'.text\n.globl foo\n.type foo,@function\nfoo: {ret}\n',
                                f'{arch}-linux-gnu')
            self.link(REFERENCE, 'provider.so', '-shared', provider)
            for address in [False, True]:
                consumer = self.obj('consumer', f'.text\n.globl _start\n_start: {call}\n{ret}\n'
                                    + ('.section .rodata,"a"\n.quad foo\n' if address else ''),
                                    f'{arch}-linux-gnu')
                for pie in [False, True]:
                    if address and pie:
                        continue  # Absolute read-only pointers require a text relocation in PIE.
                    for lld in [False, True]:
                        linker = self.root / 'ld.lld' if lld else BINARY
                        # Canonical addresses are required when read-only words
                        # cannot be filled by the loader; GNU defaults to notext.
                        self.link(linker, 'image', '-pie' if pie else '-no-pie',
                                  '-z', 'text', consumer, 'provider.so')
                        rows = self.read('image', '--dyn-syms', '-W')
                        value = re.search(r'([0-9a-f]+)\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+UND\s+foo', rows)
                        self.assertIsNotNone(value, rows)
                        self.assertEqual(int(value[1], 16) != 0, address or (not lld and not pie),
                                         (arch, address, pie, lld, rows))
                        if address:
                            words = re.search(r'0x[0-9a-f]+\s+([0-9a-f]{8})\s+([0-9a-f]{8})',
                                              self.read('image', '-x', '.rodata'))
                            self.assertIsNotNone(words)
                            self.assertEqual(int.from_bytes(bytes.fromhex(words[1] + words[2]), 'little'),
                                             int(value[1], 16))
                            self.assertNotIn('TEXTREL', self.read('image', '-dW'))
                        reference_linker = REFERENCE if lld else shutil.which(f'{arch}-linux-gnu-ld')
                        if reference_linker:
                            policy = 'text'
                            if not lld and arch == 'loongarch64' and address:
                                # GNU 2.44 publishes the canonical PLT address
                                # but still relocates the read-only word. Check
                                # its strict-text refusal and compare publication
                                # under notext; LLD and bald resolve the word.
                                refused = self.link(reference_linker, 'reference', '-no-pie',
                                                    '-z', 'text', consumer, 'provider.so', success=False)
                                self.assertNotEqual(refused.returncode, 0)
                                self.assertIn('read-only segment has dynamic relocations', refused.stderr)
                                policy = 'notext'
                            self.link(reference_linker, 'reference', '-pie' if pie else '-no-pie',
                                      '-z', policy, consumer, 'provider.so')
                            if policy == 'notext':
                                self.assertIn('TEXTREL', self.read('reference', '-dW'))
                                self.assertRegex(self.read('reference', '-rW'), r'R_LARCH_64\s+\S+\s+foo\s+\+')
                            ref = re.search(r'([0-9a-f]+)\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+UND\s+foo',
                                            self.read('reference', '--dyn-syms', '-W'))
                            self.assertIsNotNone(ref)
                            self.assertEqual(int(value[1], 16) != 0, int(ref[1], 16) != 0)


if __name__ == '__main__':
    unittest.main()
