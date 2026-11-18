#!/usr/bin/env -S uv run --managed-python --script
"""Final Y findings across PE/COFF, Mach-O and WebAssembly."""
import struct
import subprocess
import unittest
from script_support import load_script
from reference_lld import reference_lld

previous = load_script('test-final-y-ppc.py', 'final_y_ppc')
base = previous.base
absolute_contract = load_script('test-macho-absolute-export-contract.py', 'final_y_absolute_contract')


class FinalY(previous.FinalY):
    def test_final_Y27_6_librarian_refused(self):
        # The common runner prepends --no-fork, but librarian mode requires
        # /lib to be the first argument. Exercise that exact driver spelling.
        result = subprocess.run(
            [str(self.root / 'lld-link'), '/lib', '/out:out.lib', 'entry.o'],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=90)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('use llvm-lib', result.stderr)
        self.assertFalse((self.root / 'out.lib').exists())

    def pe_object(self, name, source):
        return self.obj(name, source, 'x86_64-windows-msvc')

    def test_final_Y19_10_loader_auto_import(self):
        (self.root / 'data.def').write_text('LIBRARY data.dll\nEXPORTS\ndatum DATA\n')
        self.run_tool(['llvm-dlltool', '-m', 'i386:x86-64', '-d', 'data.def', '-l', 'data.lib'])
        obj = self.pe_object('pointer', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
                             '.data\n.globl pointer\npointer: .quad datum\n.section .rdata,\"dr\"\n.long 7\n')
        args = [self.root / 'bald', '-m', 'i386pep', '-e', 'mainCRTStartup',
                '--disable-runtime-pseudo-reloc', '-o', 'out', obj, 'data.lib']
        self.run_tool(args)
        image = (self.root / 'out').read_bytes()
        pe = struct.unpack_from('<I', image, 60)[0]
        optional = pe + 24
        section_count = struct.unpack_from('<H', image, pe + 6)[0]
        sections = optional + struct.unpack_from('<H', image, pe + 20)[0]
        def offset(rva):
            for i in range(section_count):
                at = sections + 40 * i
                size, address, raw_size, raw = struct.unpack_from('<IIII', image, at + 8)
                if address <= rva < address + max(size, raw_size):
                    return raw + rva - address
            self.fail(f'RVA {rva:x} outside sections')
        directory, size = struct.unpack_from('<II', image, optional + 120)
        imports = []
        for at in range(offset(directory), offset(directory) + size - 20, 20):
            lookup, _, _, dll, iat = struct.unpack_from('<IIIII', image, at)
            self.assertNotEqual(lookup, 0)
            self.assertEqual(lookup % 8, 0)
            self.assertEqual(image[offset(dll):].split(b'\0')[0], b'data.dll')
            imports.append(iat)
        data = next(sections + 40 * i for i in range(section_count)
                    if image[sections + 40 * i:sections + 40 * i + 8].rstrip(b'\0') == b'.data')
        data_rva = struct.unpack_from('<I', image, data + 12)[0]
        self.assertIn(data_rva, imports)
        self.assertEqual(len(imports), 2)
        # Changed inputs must not reuse a native patch lacking these descriptors.
        self.env['BALD_CACHE'] = str(self.root / 'auto.cache')
        self.run_tool([*args, '--incremental'])
        self.run_tool([*args, '--incremental'])
        self.pe_object('pointer', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
                       '.data\n.globl pointer\npointer: .quad datum+8\n')
        result = self.run_tool([*args, '--incremental'], success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires runtime pseudo-relocations', result.stderr)

    def test_final_Y19_11_lld_auto_export_policy(self):
        # Exclusions match raw COFF names: _environ is an i386 spelling.
        for i386 in [False, True]:
            plain = '_plain' if i386 else 'plain'
            entry = '_mainCRTStartup' if i386 else 'mainCRTStartup'
            obj = self.obj('exports', f'.text\n.globl {entry}\n{entry}: ret\n'
                                 f'.data\n.globl {plain}, __profc_plain, _environ\n'
                                 f'{plain}: .long 1\n__profc_plain: .long 2\n_environ: .quad 0\n',
                                 target='i686-w64-windows-gnu' if i386 else 'x86_64-w64-windows-gnu')
            observations = []
            for linker in [reference_lld('ld.lld'), self.root / 'ld.lld']:
                self.run_tool([linker, '-m', 'i386pe' if i386 else 'i386pep',
                               '-e', 'mainCRTStartup', '-shared', '-o', 'out', obj])
                exports = self.run_tool(['llvm-readobj', '--coff-exports', 'out']).stdout
                names = [line.strip() for line in exports.splitlines() if 'Name:' in line]
                self.assertIn('Name: plain', names)
                self.assertNotIn('Name: __profc_plain', names)
                self.assertEqual('Name: _environ' in names, not i386)
                observations.append(names)
            self.assertEqual(*observations)

    def test_final_Y27_9_mixed_option_policy(self):
        obj = self.pe_object('mixed', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n')
        for linker in [reference_lld('lld-link'), self.root / 'lld-link']:
            rejected = self.run_tool([linker, '-shared', '/noentry', '/out:out', obj], success=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn('ignoring unknown argument', rejected.stderr)
            self.run_tool([linker, '/dll', '/noentry', '/out:out', obj])
            image = (self.root / 'out').read_bytes()
            pe = struct.unpack_from('<I', image, 60)[0]
            self.assertTrue(struct.unpack_from('<H', image, pe + 22)[0] & 0x2000)

    def test_final_Y27_10_nodefaultlib_spelling(self):
        obj = self.pe_object('main', '.text\n.globl mainCRTStartup\n'
                             'mainCRTStartup: call foo\nret\n')
        provider = self.pe_object('foo', '.text\n.globl foo\nfoo: ret\n')
        self.run_tool(['llvm-ar', 'rcs', 'real.lib', provider])
        (self.root / 'alias.lib').symlink_to('real.lib')
        for linker in [reference_lld('lld-link'), self.root / 'lld-link']:
            self.run_tool([linker, '/out:out', '/subsystem:console', '/entry:mainCRTStartup', obj,
                           '/defaultlib:alias', '/nodefaultlib:real'])
            result = self.run_tool([linker, '/out:out', '/subsystem:console', '/entry:mainCRTStartup', obj,
                                   '/defaultlib:alias', '/nodefaultlib:alias'], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('foo', result.stderr)

    def test_final_Y27_10_guard_config_size_warning(self):
        for size, flags, field in [(4, '/guard:cf', 'GuardFlags'),
                                   (0x94, '/guard:cf,longjmp', 'GuardLongJumpTargetCount'),
                                   (0xc0, '/guard:cf,longjmp,ehcont', 'GuardEHContinuationCount')]:
            obj = self.pe_object('config', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
                                 '.data\n.p2align 3\n.globl _load_config_used\n'
                                 f'_load_config_used: .long {size}\n.zero {size - 4}\n')
            for linker in [reference_lld('lld-link'), self.root / 'lld-link']:
                args = [linker, '/out:out', '/subsystem:console', '/entry:mainCRTStartup', obj, flags]
                result = self.run_tool(args)
                self.assertIn(f"structure too small to include {field}", result.stderr)
                result = self.run_tool([*args, '/WX'], success=False)
                self.assertNotEqual(result.returncode, 0)

    def test_final_Y27_10_global_data_records_live_in_globals(self):
        (self.root / 'debug.c').write_text('int globalvar=7; int mainCRTStartup(void) { return globalvar; }')
        self.run_tool(['clang', '--target=x86_64-windows-msvc', '-g', '-gcodeview', '-c', 'debug.c', '-o', 'debug.obj'])
        for linker in [reference_lld('lld-link'), self.root / 'lld-link']:
            self.run_tool([linker, '/out:out.exe', '/subsystem:console', '/entry:mainCRTStartup', '/debug', '/pdb:out.pdb', 'debug.obj'])
            modules = self.run_tool(['llvm-pdbutil', 'dump', '-symbols', 'out.pdb']).stdout
            globals_ = self.run_tool(['llvm-pdbutil', 'dump', '-globals', 'out.pdb']).stdout
            self.assertNotIn('S_GDATA32', modules)
            self.assertIn('globalvar', globals_)

    def test_final_Y27_10_reproducible_timestamp_policy(self):
        obj = self.pe_object('timestamp', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n')
        for flags, expected in [([], 0), (['/timestamp:123456'], 123456)]:
            self.run_tool([self.root / 'lld-link', '/out:out', '/subsystem:console', '/entry:mainCRTStartup', obj, *flags])
            image = (self.root / 'out').read_bytes()
            pe = struct.unpack_from('<I', image, 60)[0]
            self.assertEqual(struct.unpack_from('<I', image, pe + 8)[0], expected)

    def test_final_Y27_10_incremental_global_records(self):
        self.env['BALD_CACHE'] = str(self.root / 'pdb.cache')
        args = [self.root / 'lld-link', '/out:out.exe', '/subsystem:console', '/entry:mainCRTStartup',
                '/debug', '/pdb:out.pdb', '/incremental', '/opt:noicf', 'debug.obj']
        for source in ['int globalvar=7; int mainCRTStartup(void) { return globalvar; }',
                       'struct Pair { int a, b; }; struct Pair globalvar={9,8}; '
                       'int mainCRTStartup(void) { return globalvar.a; }']:
            (self.root / 'debug.c').write_text(source)
            self.run_tool(['clang', '--target=x86_64-windows-msvc', '-g', '-gcodeview', '-c', 'debug.c', '-o', 'debug.obj'])
            self.run_tool(args)
            modules = self.run_tool(['llvm-pdbutil', 'dump', '-symbols', 'out.pdb']).stdout
            globals_ = self.run_tool(['llvm-pdbutil', 'dump', '-globals', 'out.pdb']).stdout
            self.assertNotIn('S_GDATA32', modules)
            self.assertEqual(globals_.count('`globalvar`'), 1)
        self.assertIn('Pair', globals_)

    def test_final_Y24_5_lld_absolute_exports(self):
        obj = self.obj('absolute', '.text\n.globl _main\n_main: retq\n.globl _absolute\n'
                       '.set _absolute, 0x1234\n', 'x86_64-apple-macos')
        (self.root / 'ld64.lld').symlink_to(base.BINARY)
        self.run_tool([reference_lld('ld64.lld'), '-dylib', '-arch', 'x86_64',
                       '-platform_version', 'macos', '11.0', '11.0', '-o', 'libSystem.dylib',
                       '-install_name', '/usr/lib/libSystem.B.dylib', obj])
        for reference, linker in [(True, reference_lld('ld64.lld')),
                                  (False, self.root / 'ld64.lld')]:
            self.run_tool([linker, '-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0',
                           '-o', 'out', obj, 'libSystem.dylib', '-e', '_main'])
            exports = self.run_tool(['llvm-objdump', '--macho', '--exports-trie', 'out']).stdout
            row = next(line.strip() for line in exports.splitlines() if '_absolute' in line)
            self.assertIn('_absolute [absolute]', row)
            image = self.root / 'out'
            metadata = absolute_contract.macho(image)
            image_base = next(struct.unpack_from('<Q', payload, 24)[0]
                              for cmd, payload in metadata['commands']
                              if cmd == 0x19 and payload[8:24].rstrip(b'\0') == b'__TEXT')
            self.assertNotEqual(image_base, 0, 'exercise absolute exports at a nonzero image base')
            # Dyld consumes KIND_ABSOLUTE without adding the image base. LLD
            # subtracts it, while Bald preserves the raw N_ABS value as ld64 does.
            # llvm-objdump adds the image base to its displayed trie address,
            # so matching that presentation would copy LLD's incorrect payload.
            expected = (0x1234 - image_base) % (1 << 64) if reference else 0x1234
            self.assertEqual(absolute_contract.exports(image)['_absolute'], (2, expected),
                             (linker, image_base, row))
            symbol = metadata['symbols']['_absolute']
            self.assertEqual((symbol[0] & 0x0e, symbol[3]), (2, 0x1234))


if __name__ == '__main__':
    unittest.main()
