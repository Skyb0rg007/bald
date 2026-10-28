#!/usr/bin/env python3
"""Independent original witnesses for F1083-89 and F1095-1100."""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
SPLIT = '--split' in sys.argv
if SPLIT: sys.argv.remove('--split')


class Mixed(Audit):
    def setUp(self):
        super().setUp()
        if SPLIT:
            for flavor, backend in [('bald', 'bald-elf'), ('ld.lld', 'bald-elf'), ('ld64.lld', 'bald-macho'), ('lld-link', 'bald-pe'), ('wasm-ld', 'bald-wasm')]:
                (self.root / flavor).unlink()
                (self.root / flavor).symlink_to(self.binary.parent / backend)

    def link(self, flavor, objects, flags=(), **kwargs):
        if SPLIT and flavor == 'bald':
            pe = any(str(flag) in ['i386pe', 'i386pep'] for flag in flags)
            (self.root / 'bald').unlink()
            (self.root / 'bald').symlink_to(self.binary.parent / ('bald-pe' if pe else 'bald-elf'))
        return super().link(flavor, objects, flags, **kwargs)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text)
        return path

    def flags(self, arch, *extra):
        return ['-arch', arch, '-platform_version', 'macos', '13', '13', *extra]

    def stub(self, arch):
        return self.write('libSystem.tbd', f'''--- !tapi-tbd
tbd-version: 4
targets: [ {arch}-macos ]
install-name: /usr/lib/libSystem.B.dylib
exports:
  - targets: [ {arch}-macos ]
    symbols: [ _puts, dyld_stub_binder ]
...
''')

    def signature(self, path):
        data = path.read_bytes()
        command = next(raw for kind, raw in macho(path)['commands'] if kind == 0x1d)
        start = struct.unpack_from('<I', command, 8)[0]
        count = struct.unpack_from('>I', data, start + 8)[0]
        for i in range(count):
            kind, off = struct.unpack_from('>II', data, start + 12 + i * 8)
            if kind == 0:
                directory = start + off
                at = directory + struct.unpack_from('>I', data, directory + 20)[0]
                return data[at:].split(b'\0', 1)[0].decode()
        self.fail('missing CodeDirectory')

    def test_f1083_absolute_pointer_to_got_rejected(self):
        obj = self.obj('got', '.globl _main\n_main:ret\n.data\n.globl _g\n_g:.quad 1\n.quad _g@GOT\n', 'arm64-apple-macos13')
        for reference in [False, True]:
            result, _ = self.link('ld64.lld', [obj, self.stub('arm64')], self.flags('arm64'), reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('PC-relative', result.stderr.decode())

    def test_f1084_dylib_signature_identifier(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('lib', '.globl _foo\n_foo:ret\n', arch + '-apple-macos13')
            flags = self.flags(arch, '-dylib', '-adhoc_codesign', '-install_name', '/usr/lib/libreal.1.dylib')
            for reference in [False, True]:
                result, out = self.link('ld64.lld', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(self.signature(out), 'libreal.1.dylib')

    def test_f1085_map_synthetics_literals_and_dead(self):
        source = 'extern int puts(const char*); __attribute__((constructor)) static void c(void){puts("c");} const char *lit="literal"; int main(void){return 0;}'
        for arch in ['arm64', 'x86_64']:
            src = self.write('map.c', source)
            obj = self.root / 'map.o'
            self.checked(['clang', '--target=' + arch + '-apple-macos13', '-c', src, '-o', obj])
            for reference in [False, True]:
                path = self.root / ('reference.map' if reference else 'candidate.map')
                result, out = self.link('ld64.lld', [obj, self.stub(arch)], self.flags(arch, '-dead_strip', '-map', path), reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                text = path.read_text()
                for item in ['_puts', 'non-lazy-pointer', 'literal string: c', 'compact unwind info', '# Dead Stripped Symbols:', '_lit', 'literal string: literal']:
                    self.assertIn(item, text)
                self.assertGreater(text.index('_lit'), text.index('# Dead Stripped Symbols:'))
                self.assertIn(str(self.root / 'libSystem.tbd'), text)
            commons = self.obj('commons', '.comm _one,8,3\n.comm _two,16,3\n', arch + '-apple-macos13')
            path = self.root / 'commons.map'
            result, _ = self.link('ld64.lld', [commons], self.flags(arch, '-dylib', '-map', path))
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            sizes = {row.split()[-1]: int(row.split()[1], 16) for row in path.read_text().splitlines() if row.startswith('0x') and row.split()[-1] in ['_one', '_two']}
            self.assertEqual(sizes, {'_one': 8, '_two': 16})

    def relocs(self, path):
        data = bytearray(path.read_bytes())
        at = 32
        rows = []
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            command, size = struct.unpack_from('<II', data, at)
            if command == 0x19:
                for index in range(struct.unpack_from('<I', data, at + 64)[0]):
                    section = at + 72 + index * 80
                    off, count = struct.unpack_from('<II', data, section + 56)
                    rows.extend(off + i * 8 for i in range(count))
            at += size
        return data, rows

    def test_f1086_relocation_attributes(self):
        cases = {
            'x86_64': '.globl _main,_f\n_main:call _f\nleaq _g(%rip),%rax\nret\n_f:ret\n.data\n.globl _g\n_g:.quad _f\n',
            'arm64': '.globl _main,_f\n_main:bl _f\nadrp x0,_g@PAGE\nadd x0,x0,_g@PAGEOFF\nret\n_f:ret\n.data\n.globl _g\n_g:.quad _f\n',
        }
        for arch, source in cases.items():
            obj = self.obj('reloc', source, arch + '-apple-macos13')
            original, relocations = self.relocs(obj)
            for index, at in enumerate(relocations):
                data = bytearray(original)
                info = struct.unpack_from('<I', data, at + 4)[0]
                struct.pack_into('<I', data, at + 4, info ^ (1 << 24))
                changed = self.root / f'bad-{index}.o'
                changed.write_bytes(data)
                for reference in [False, True]:
                    result, _ = self.link('ld64.lld', [changed, self.stub(arch)], self.flags(arch), reference=reference)
                    self.assertNotEqual(result.returncode, 0, (arch, index, reference))
                    self.assertIn('PC-relative', result.stderr.decode())

    def test_f1087_export_stdcall_fixups(self):
        for bits, target, mode in [(32, 'i686-windows-gnu', 'i386pe'), (64, 'x86_64-windows-gnu', 'i386pep')]:
            obj = self.obj('exports', '.text\n.globl ' + ('_cfn' if bits == 32 else 'cfn') + '\n' + ('_cfn' if bits == 32 else 'cfn') + ':ret\n.data\n.globl ' + ('_dv' if bits == 32 else 'dv') + '\n' + ('_dv' if bits == 32 else 'dv') + ':.long 3\n', target)
            definition = self.write('exports.def', 'EXPORTS\n cfn@4\n dv@8 DATA\n')
            for disabled in [False, True]:
                result, out = self.link('bald', [obj, definition], ['-m', mode, '-shared', '-e', '0', *(['--disable-stdcall-fixup'] if disabled else [])])
                self.assertEqual(result.returncode == 0, not disabled, result.stderr.decode())
                if not disabled:
                    exports = self.checked(['llvm-readobj', '--coff-exports', out]).decode()
                    self.assertIn('Name: cfn@4', exports)
                    self.assertIn('Name: dv@8', exports)

    def test_f1088_x64_stdcall_both_directions(self):
        for decorated in [False, True]:
            reference, definition = ('cfn', 'cfn@4') if decorated else ('cfn@4', 'cfn')
            caller = self.obj('caller', f'.text\n.globl main\nmain:call "{reference}"\nret\n', 'x86_64-windows-gnu')
            callee = self.obj('callee', f'.text\n.globl "{definition}"\n"{definition}":ret\n', 'x86_64-windows-gnu')
            for disabled in [False, True]:
                result, _ = self.link('bald', [caller, callee], ['-m', 'i386pep', '-e', 'main', *(['--disable-stdcall-fixup'] if disabled else [])])
                self.assertEqual(result.returncode == 0, not disabled, result.stderr.decode())

    def test_f1089_lto_definition_precedes_archive(self):
        def compile(name, text, lto=False):
            src = self.write(name + '.c', text)
            out = src.with_suffix('.obj')
            self.checked(['clang', '--target=x86_64-windows-msvc', '-O2', '-c', *(['-flto'] if lto else []), src, '-o', out])
            return out
        main = compile('main', 'int foo(void); int mainCRTStartup(void){return foo();}')
        ir = compile('ir', 'int foo(void){return 1;}', True)
        native = compile('native', 'int foo(void){return 2;}')
        archive = self.root / 'native.lib'
        self.checked(['llvm-ar', 'rcs', archive, native])
        rsp = self.root / 'inputs.rsp'
        for lazy in [False, True]:
            inputs = [main, '/start-lib', ir, native, '/end-lib'] if lazy else [main, ir, archive]
            for reference in [False, True]:
                result, out = self.link('lld-link', inputs, ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/linkreprofullpathrsp:' + str(rsp)], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertNotIn('.lto.obj', rsp.read_text())
                image = self.checked(['llvm-objdump', '-d', out]).decode()
                self.assertIn('movl\t$0x1, %eax', image)

    def test_f1095_response_trailing_backslash(self):
        cases = [('ld.lld', 'x86_64-linux-gnu', '.globl _start\n_start:ret\n', []), ('ld64.lld', 'arm64-apple-macos13', '.globl _main\n_main:ret\n', self.flags('arm64', '-dylib'))]
        cases.append(('wasm-ld', 'wasm32-unknown-unknown', '.functype _start () -> ()\n.globl _start\n_start:\n.functype _start () -> ()\nend_function\n', ['--no-entry']))
        for flavor, target, asm, flags in cases:
            obj = self.obj('response', asm, target)
            out = self.root / 'trailing\\'
            rsp = self.write('response.rsp', ' '.join(map(str, [*flags, obj, '-o', out])))
            result = self.tool([self.root / flavor, *([] if flavor == 'wasm-ld' else ['--no-fork']), '@' + str(rsp)])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue(out.exists())
            out.unlink()
            reference = self.tool([reference_lld(flavor), '@' + str(rsp)])
            self.assertEqual(reference.returncode, 0, reference.stderr.decode())
            self.assertTrue(out.exists())

    def test_f1096_incremental_ignores_initialized_virtual_size(self):
        obj = self.obj('virtual', '.section .foo,"xr"\n.globl mainCRTStartup\nmainCRTStartup:mov $1,%eax\nret\n', 'x86_64-windows-msvc')
        data = bytearray(obj.read_bytes())
        count = struct.unpack_from('<H', data, 2)[0]
        for i in range(count):
            at = 20 + 40 * i
            if data[at:at+8].rstrip(b'\0') == b'.foo':
                struct.pack_into('<I', data, at + 8, 0x1000000)
        obj.write_bytes(data)
        for reference in [False, True]:
            result, out = self.link('lld-link', [obj], ['/incremental', '/debug', '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertLess(out.stat().st_size, 1_000_000)

    def test_f1097_huge_empty_alignment(self):
        obj = self.obj('align', '.globl _start\n_start:ret\n')
        script = self.write('align.ld', 'SECTIONS { .foo : ALIGN(0xfffffffffffff000) { } }')
        for flavor in ['bald', 'ld.lld']:
            result, _ = self.link(flavor, [obj], ['-T', script])
            self.assertNotEqual(result.returncode, 101)
            self.assertEqual(result.returncode == 0, flavor == 'bald', result.stderr.decode())
            if flavor == 'ld.lld': self.assertIn('alignment must be power of 2', result.stderr.decode())

    def test_f1098_changed_invalid_local_section(self):
        src = self.write('changed.c', 'int counter=5; int g(int); void _start(void){g(counter);}')
        other = self.write('other.c', 'int g(int x){return x*2;}')
        obj, second = self.root / 'changed.o', self.root / 'other.o'
        for source, output in [(src, obj), (other, second)]:
            self.checked(['gcc', '-O1', '-c', '-fPIC', source, '-o', output])
        result, out = self.link('ld.lld', [obj, second], ['--incremental', '-pie'])
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        data = bytearray(obj.read_bytes())
        shoff = struct.unpack_from('<Q', data, 40)[0]
        count = struct.unpack_from('<H', data, 60)[0]
        for i in range(count):
            row = struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64*i)
            if row[1] != 2: continue
            strings = struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64*row[6])
            for j in range(row[5] // 24):
                at = row[4] + j*24
                name = struct.unpack_from('<I', data, at)[0]
                if data[strings[4]+name:].split(b'\0', 1)[0] == b'counter':
                    data[at+4] = 0
                    struct.pack_into('<H', data, at+6, 0x800d)
        obj.write_bytes(data)
        result, _ = self.link('ld.lld', [obj, second], ['--incremental', '-pie'])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(result.returncode, 101)
        self.assertIn('section index', result.stderr.decode())

    def test_f1099_hash_size_numeric(self):
        obj = self.obj('hash', '.globl _start\n_start:ret\n')
        for value in ['0', 'abc', '16', '0x10', '16tail', '-1']:
            for joined in [False, True]:
                option = ['--hash-size=' + value] if joined else ['--hash-size', value]
                result, _ = self.link('bald', [obj], option)
                self.assertEqual(result.returncode == 0, value not in ['0', 'abc'], result.stderr.decode())

    def test_f1100_empty_output_uses_default(self):
        obj = self.obj('output', '.globl _start\n_start:ret\n')
        for reference in [False, True]:
            command = [reference_lld('ld.lld')] if reference else [self.root / 'ld.lld', '--no-fork']
            result = self.tool([*command, obj, '-o', ''])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((self.root / 'a.out').exists())
            (self.root / 'a.out').unlink()
            script = self.write('output.ld', 'OUTPUT(custom)')
            result = self.tool([*command, obj, '-o', '', '-T', script])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((self.root / 'custom').exists())
            (self.root / 'custom').unlink()


if __name__ == '__main__':
    unittest.main()
