#!/usr/bin/env -S uv run --managed-python --script
"""Regressions for the second ten open Y findings (scope at f16a88f47)."""
import os
from pathlib import Path
import subprocess
import struct
import unittest

from script_support import load_script, require_linux_x86_64
from reference_lld import reference_lld

base = load_script('test-cataloged-options.py', 'open_y_support')


class SecondOpenY(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    read = base.CatalogedOptions.read

    def test_sectcreate_and_dependency_replay(self):
        self.obj('mac', '.text\n.globl _main\n_main: ret\n', 'x86_64-apple-macos')
        blob = self.root / 'payload'
        blob.write_bytes(b'first-payload')
        self.env['BALD_CACHE'] = str(self.root / 'cache')
        args = [self.root / 'bald', '-arch', 'x86_64', '-platform_version', 'macos',
                '11.0', '11.0', '-static', '-e', '_main', '-o', 'out', 'mac.o', '-sectcreate', '__DATA',
                '__payload', 'payload', '--dependency-file=deps']
        for payload in [b'first-payload', b'other-payload']:
            blob.write_bytes(payload)
            self.run_tool(args)
            self.assertIn(payload, (self.root / 'out').read_bytes())
            dependencies = (self.root / 'deps').read_bytes()
            self.assertIn(b'payload', dependencies)
            self.run_tool(args)
            self.assertEqual(dependencies, (self.root / 'deps').read_bytes())

    def test_null_dependency_order(self):
        self.obj('z-last', '.data\n.quad 42\n')
        self.obj('a-first', '.data\n.quad 17\n')
        self.env['BALD_CACHE'] = str(self.root / 'cache')
        args = [self.root / 'bald', '--threads=1', '--stats', '-o', 'out',
                'z-last.o', 'entry.o', 'a-first.o', '--dependency-file=deps']
        self.run_tool(args[:-1])
        self.run_tool(args)
        before = (self.root / 'deps').read_bytes()
        result = self.run_tool(args)
        self.assertIn('null-link', result.stderr)
        self.assertEqual(before, (self.root / 'deps').read_bytes())

    def test_lld_bss_rel_ro(self):
        obj = self.obj('relro', '.text\n.globl _start\n_start: ret\n'
                       '.section .bss.rel.ro,"aw",@nobits\n.zero 8\n'
                       '.section .bss.rel.ro.extra,"aw",@nobits\n.zero 8\n')
        for linker in [base.LLD, self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', '-z', 'relro', obj])
            self.assertRegex(self.read('-SW'), r'\.bss\.rel\.ro\s+NOBITS')
            segments = self.read('-lW')
            self.assertIn('GNU_RELRO', segments)
            self.assertIn('.bss.rel.ro', segments)
        self.run_tool([self.root / 'bald', '-o', 'out', obj])
        self.assertNotIn('.bss.rel.ro', self.read('-SW'))
        # Cross the production parallel-binning threshold, with one preclassified file.
        many = self.obj('many', '.text\n.globl _start\n_start: ret\n' + ''.join(
            f'.section .bss.rel.ro.p{i},"aw",@nobits\n.zero 8\n' for i in range(8192)))
        self.run_tool([self.root / 'ld.lld', '--threads=4', '-o', 'out', many])
        self.assertRegex(self.read('-SW'), r'\.bss\.rel\.ro\s+NOBITS')
        self.assertIn('GNU_RELRO', self.read('-lW'))

    def test_dropped_dso_size_has_no_dynamic_relocation(self):
        self.obj('lib', '.data\n.globl sized\n.type sized,@object\n'
                 '.size sized,16\nsized: .zero 16\n')
        self.run_tool([base.GNU, '-shared', '-o', 'libsize.so', 'lib.o'])
        obj = self.obj('size', '.text\n.globl _start\n_start: ret\n'
                       '.section .rodata,"a",@progbits\n.weak sized\n'
                       '.quad sized@SIZE\n.long sized@SIZE+4\n')
        self.obj('keep', '.data\n.globl unrelated\nunrelated: .quad 42\n')
        self.run_tool([base.GNU, '-shared', '-o', 'libkeep.so', 'keep.o'])
        for linker in [base.GNU, self.root / 'bald', base.LLD, self.root / 'ld.lld']:
            for keep in [[], ['--no-as-needed', './libkeep.so']]:
                self.run_tool([linker, '-o', 'out', obj, '--as-needed', './libsize.so', *keep])
                self.assertNotIn('SIZE', self.read('-rW'))
                dynamic = self.read('-dW')
                self.assertNotIn('libsize.so', dynamic)
                self.assertEqual('libkeep.so' in dynamic, bool(keep))
                self.assertNotIn('TEXTREL', dynamic)
                self.run_tool(['llvm-objcopy', '--dump-section', '.rodata=size.bin', 'out'])
                size = 16 if linker in [base.LLD, self.root / 'ld.lld'] else 0
                self.assertEqual((self.root / 'size.bin').read_bytes(), struct.pack('<QI', size, size + 4),
                                 (str(linker), keep))

    def test_i386_nocopyreloc(self):
        target = 'i386-linux-gnu'
        self.obj('shared', '.text\n.globl fun\n.type fun,@function\nfun: ret\n.data\n.globl datum\n.type datum,@object\n'
                 '.size datum,4\ndatum: .long 123\n', target)
        self.run_tool([base.GNU, '-m', 'elf_i386', '-shared', '-o', 'lib.so', 'shared.o'])
        obj = self.obj('read', '.text\n.globl _start\n_start: movl datum,%eax\nret\n'
                       '.long datum-.\n.long fun\n', target)
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-m', 'elf_i386', '-o', 'out', obj, './lib.so',
                           '-z', 'nocopyreloc'])
            relocations = self.read('-rW')
            self.assertNotIn('COPY', relocations)
            self.assertIn('R_386_32', relocations)
            self.assertIn('R_386_PC32', relocations)
            self.assertIn('JUMP_SLOT', relocations)
            self.assertIn('TEXTREL', self.read('-dW'))
            result = self.run_tool([linker, '-m', 'elf_i386', '-o', 'out', obj, './lib.so',
                                    '-z', 'nocopyreloc', '-z', 'text'], success=False)
            self.assertNotEqual(result.returncode, 0)

    def test_fat_lto_uses_ir_and_preserves_archive_selection(self):
        require_linux_x86_64(self)
        (self.root / 'ir.c').write_text('int value(void) { return 42; }')
        self.run_tool(['clang', '-emit-llvm', '-c', 'ir.c', '-o', 'ir.bc'])
        self.obj('fat', '.text\n.globl value\n.type value,@function\n'
                 'value: mov $7,%eax\nret\n')
        self.run_tool(['llvm-objcopy', '--add-section', '.llvm.lto=ir.bc', 'fat.o'])
        self.run_tool(['llvm-ar', 'rcs', 'fat.a', 'fat.o'])
        self.obj('call', '.text\n.globl _start\n_start: call value\n'
                 'mov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for input in ['fat.o', 'fat.a']:
            for flags, code in [([], 7), (['--fat-lto-objects'], 42),
                                (['--fat-lto-objects', '--no-fat-lto-objects'], 7)]:
                self.run_tool([self.root / 'ld.lld', '-o', 'out', 'call.o', input, *flags])
                result = subprocess.run([self.root / 'out'], cwd=self.root)
                self.assertEqual(result.returncode, code, (input, flags))
        # An unreferenced fat member with an unresolved IR reference is not linked.
        self.run_tool([self.root / 'ld.lld', '-o', 'out', 'entry.o', 'fat.a', '--fat-lto-objects'])

    def test_debug_only_undefined_follows_the_personality(self):
        obj = self.obj('debug', '.section .debug_info,"",@progbits\n.quad missing\n')
        for linker in [base.GNU, self.root / 'bald']:
            result = self.run_tool([linker, '-o', 'out', 'entry.o', obj], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('missing', result.stderr)
            self.run_tool([linker, '-o', 'out', 'entry.o', obj, '-S'])
        for linker in [base.LLD, self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', 'entry.o', obj])

    def test_common_does_not_extract_an_archive_definition(self):
        target = 'x86_64-apple-macos'
        self.obj('common', '.comm _value,8,3\n', target)
        self.obj('strong', '.data\n.globl _value\n_value: .quad 123\n', target)
        self.run_tool(['llvm-ar', 'rcs', 'strong.a', 'strong.o'])
        for linker in [reference_lld('ld64.lld'), self.root / 'bald']:
            self.run_tool([linker, '-arch', 'x86_64', '-platform_version', 'macos', '11.0',
                           '11.0', '-dylib', '-o', 'out', 'common.o', 'strong.a'])
            self.assertIn('Section: __common', self.run_tool(['llvm-readobj', '--symbols', 'out']).stdout)

    def test_macho_common_policies(self):
        target = 'x86_64-apple-macos'
        self.obj('common', '.comm _value,8,3\n.data\n.quad _value\n', target)
        (self.root / 'lib.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\n'
            'targets: [ x86_64-macos ]\ninstall-name: /usr/lib/libvalue.dylib\n'
            'exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _value ]\n...\n')
        args = [self.root / 'bald', '-arch', 'x86_64', '-platform_version', 'macos',
                '11.0', '11.0', '-dylib', '-o', 'out', 'common.o', 'lib.tbd']
        for flags, imported in [([], False), (['-commons', 'use_dylibs'], True),
                (['-commons', 'use_dylibs', '-commons', 'ignore_dylibs'], False)]:
            self.run_tool(args + flags)
            symbols = self.run_tool(['llvm-nm', 'out']).stdout
            self.assertEqual('U _value' in symbols, imported, symbols)
        result = self.run_tool(args + ['-commons', 'error'], success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('_value', result.stderr)

    def test_supported_strict_diagnostics(self):
        # Existing Mach-O tests deliberately require this stricter diagnosis.
        self.obj('mac', '.text\n.globl _test\n_test: ret\n', 'x86_64-apple-macos')
        args = ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0',
                '-dylib', '-o', 'out', 'mac.o', '-alias', '_missing', '_alias']
        reference = self.run_tool([reference_lld('ld64.lld'), *args])
        self.assertIn('warning', reference.stderr.lower())
        result = self.run_tool([self.root / 'bald', *args], success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('_missing', result.stderr)
        # PE COMDAT selection follows LLD in GNU-style links too.
        for name, size in [('small', 4), ('large', 8)]:
            self.obj(name, '.section .rdata$part,"dr",same_size,part\n'
                     f'.globl part\npart: .zero {size}\n', 'x86_64-windows-gnu')
        for linker in [base.LLD, self.root / 'ld.lld', self.root / 'bald']:
            result = self.run_tool([linker, '-m', 'i386pep', '-shared', '-o', 'out',
                                    'small.o', 'large.o'], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('part', result.stderr)

    def test_macho_tls_relocation_types(self):
        for target, arch, forms, tlvp in [
            ('x86_64-apple-macos', 'x86_64', ['leaq _tv(%rip),%rax\nret',
                'movq _tv@GOTPCREL(%rip),%rax\nret', 'ret\n.data\n.quad _tv'],
                'movq _tv@TLVP(%rip),%rax\nret'),
            ('arm64-apple-macos', 'arm64', ['adrp x0,_tv@PAGE\nadd x0,x0,_tv@PAGEOFF\nret',
                'adrp x0,_tv@GOTPAGE\nldr x0,[x0,_tv@GOTPAGEOFF]\nret',
                'ret\n.data\n.quad _tv'],
                'adrp x0,_tv@TLVPPAGE\nldr x0,[x0,_tv@TLVPPAGEOFF]\nret')]:
            descriptor = ('.section __DATA,__thread_vars,thread_local_variables\n'
                '.globl _tv\n_tv: .quad 0,0,_init\n'
                '.section __DATA,__thread_data,thread_local_regular\n_init: .quad 1\n')
            for linker in [reference_lld('ld64.lld'), self.root / 'bald']:
                args = [linker, '-arch', arch, '-platform_version', 'macos', '11.0', '11.0',
                        '-dylib', '-o', 'out', 'tls.o']
                for form in forms:
                    self.obj('tls', descriptor + '.text\n.globl _test\n_test: ' + form + '\n', target)
                    result = self.run_tool(args, success=False)
                    self.assertNotEqual(result.returncode, 0, (arch, form))
                    self.assertIn('thread', result.stderr.lower())
                self.obj('tls', descriptor + '.text\n.globl _test\n_test: ' + tlvp + '\n', target)
                self.run_tool(args)
                # Both text stubs and binary dylibs must preserve the export kind.
                self.obj('tls', descriptor, target)
                self.run_tool([linker, '-arch', arch, '-platform_version', 'macos', '11.0',
                               '11.0', '-dylib', '-o', 'libtls.dylib', 'tls.o'])
                (self.root / 'libtls.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\n'
                    f'targets: [ {arch}-macos ]\ninstall-name: /usr/lib/libtls.dylib\n'
                    f'exports:\n  - targets: [ {arch}-macos ]\n'
                    '    symbols: [ _regular ]\n    thread-local-symbols: [ _tv ]\n...\n')
                for library in ['libtls.tbd', 'libtls.dylib']:
                    self.obj('tls', '.text\n.globl _test\n_test: ' + tlvp + '\n', target)
                    self.run_tool(args + [library])
                self.obj('tls', '.text\n.globl _test\n_test: ' + tlvp.replace('_tv', '_regular') + '\n', target)
                result = self.run_tool(args + ['libtls.tbd'], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('thread', result.stderr.lower())

    def test_macho_tls_edits_cannot_bypass_validation(self):
        self.env['BALD_CACHE'] = str(self.root / 'tls.cache')
        target = 'x86_64-apple-macos'
        stub = ('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\n'
                'install-name: /usr/lib/libtls.dylib\nexports:\n'
                '  - targets: [ x86_64-macos ]\n    thread-local-symbols: [ _tv ]\n...\n')
        (self.root / 'lib.tbd').write_text(stub)
        self.obj('tls', '.text\n.globl _test\n_test: movq _tv@TLVP(%rip),%rax\nret\n', target)
        args = [self.root / 'bald', '-arch', 'x86_64', '-platform_version', 'macos',
                '11.0', '11.0', '-dylib', '--incremental', '-o', 'out', 'tls.o', 'lib.tbd']
        self.run_tool(args)
        self.run_tool(args)
        (self.root / 'lib.tbd').write_text(stub.replace('thread-local-symbols', 'symbols'))
        result = self.run_tool(args, success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('thread', result.stderr.lower())
        self.obj('tls', '.text\n.globl _test\n_test: movq _tv@GOTPCREL(%rip),%rax\nret\n', target)
        self.run_tool(args)
        self.obj('tls', '.text\n.globl _test\n_test: movq _tv@TLVP(%rip),%rax\nret\n', target)
        result = self.run_tool(args, success=False)
        self.assertNotEqual(result.returncode, 0)
        (self.root / 'lib.tbd').write_text(stub)
        self.run_tool(args)
        self.obj('tls', '.text\n.globl _test\n_test: movq _tv@GOTPCREL(%rip),%rax\nret\n', target)
        result = self.run_tool(args, success=False)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
