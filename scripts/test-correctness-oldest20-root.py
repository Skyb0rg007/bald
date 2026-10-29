#!/usr/bin/env python3
"""Independent GNU/LLD differential witnesses for six oldest20 format fixes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, macho
from reference_lld import reference_lld

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binaries', type=Path, required=True)
parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
parser.add_argument('--reference-only', action='store_true')
options, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class Formats(Audit):
    binary = options.binaries.resolve() / ('bald-elf' if options.frontend == 'native' else 'bald')

    def setUp(self):
        super().setUp()
        targets = {'ld': 'elf', 'ld.lld': 'elf', 'lld-link': 'pe',
                   'ld64.lld': 'macho', 'wasm-ld': 'wasm',
                   'x86_64-w64-mingw32-ld': 'pe', 'mingw-lld/ld.lld': 'pe'}
        for alias, kind in targets.items():
            path = self.root / alias
            path.parent.mkdir(exist_ok=True)
            path.unlink(missing_ok=True)
            path.symlink_to(options.binaries.resolve() / ('bald-' + kind if options.frontend == 'native' else 'bald'))

    def tool(self, args, cache=False):
        result = super().tool(args, cache)
        if os.environ.get('BALD_OLDEST20_RECEIPTS'):
            row = {'test': self.id(), 'command': list(map(str, args)), 'cwd': str(self.root),
                   'status': result.returncode, 'stdout': result.stdout.decode(errors='replace'),
                   'stderr': result.stderr.decode(errors='replace')}
            with open(os.environ['BALD_OLDEST20_RECEIPTS'], 'a') as stream:
                stream.write(json.dumps(row) + '\n')
        return result

    def refs(self):
        return [True] if options.reference_only else [True, False]

    def linked(self, flavor, objects, flags=(), reference=False, **kwargs):
        result, image = self.link(flavor, objects, flags, reference=reference, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def test_F1280_gnu_remap_file_words_comments_and_lld_byte_names(self):
        chosen = self.obj('chosen', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
        rules = self.root / 'remaps'
        for text in ['logical.o chosen.o', 'logical.o\t chosen.o # comment',
                     'logical.o=chosen.o#comment', 'logical.o= chosen.o',
                     'logical.o=chosen.o=ignored', 'logical.o chosen.o ignored',
                     '\n # comment\nlogical.o=chosen.o\r\n']:
            rules.write_text(text + '\n')
            for reference in self.refs():
                output = self.linked('bald', ['logical.o'], ['--remap-inputs-file', rules], reference)
                self.assertEqual(self.tool([output]).returncode, 42, text)
        for text in ['logical.o', 'logical.o=', 'logical.o =chosen.o', 'logical.o==chosen.o']:
            rules.write_text(text + '\n')
            for reference in self.refs():
                result, _ = self.link('bald', ['logical.o'], ['--remap-inputs-file=' + str(rules)], reference=reference)
                self.assertNotEqual(result.returncode, 0, text)
        tagged = self.root / 'chosen#tag.o'
        tagged.write_bytes(chosen.read_bytes())
        rules.write_text('logical.o=chosen#tag.o\n')
        for reference in self.refs():
            self.linked('ld.lld', ['logical.o'], ['--remap-inputs-file=' + str(rules)], reference)
        if not options.reference_only:
            rules.write_text('logical.o=chosen.o\n')
            self.compare('bald', ['logical.o'], ['--remap-inputs-file=' + str(rules)])
            self.compare('bald', ['logical.o'], ['--remap-inputs-file=' + str(rules)])
            self.assertIn('bald: null-link:', self.routes[-1]['stderr'])
            replacement = self.obj('new', '.globl _start\n_start:mov $60,%eax;mov $17,%edi;syscall\n')
            rules.write_text('logical.o new.o # edit\n')
            output, _ = self.compare('bald', ['logical.o'], ['--remap-inputs-file=' + str(rules)])
            self.assertEqual(self.tool([output]).returncode, 17)

    def test_F1282_raw_output_r_rx_rwx_rw_nobits_order(self):
        source = '.section .rodata,"a"\n.byte 0x10\n.text\n.globl _start\n_start:.byte 0x11,0x11\n.section .rwx,"awx"\n.byte 0x44\n.data\n.byte 0x22\n'
        for bss in ['', '.bss\n.zero 4\n']:
            obj = self.obj('raw', source + bss)
            for reference in self.refs():
                output = self.linked('ld.lld', [obj], ['--oformat=binary'], reference)
                self.assertEqual(output.read_bytes(), bytes.fromhex('10 00 00 00 11 11 44 22'))
        noexec = self.obj('noexec', '.globl _start\n_start:ret\n.data\n.byte 0x22\n')
        for reference in self.refs():
            output = self.linked('ld.lld', [noexec], ['--oformat=binary'], reference)
            self.assertEqual(output.read_bytes(), b'\xc3\x22')

    def test_F1289_shared_memory_synthetic_tls_entry_runtime(self):
        source = self.root / 'tls.c'
        source.write_text('_Thread_local int tl=5; int get(void){return tl;}')
        obj = source.with_suffix('.o')
        self.checked(['clang', '--target=wasm32', '-O1', '-matomics', '-mbulk-memory', '-c', source, '-o', obj])
        for entry in ['__wasm_init_tls', '__tls_base', '__tls_size', '__tls_align']:
            for reference in self.refs():
                flags = ['--entry=' + entry, '--shared-memory', '--max-memory=131072', '--export=get', '--export=__wasm_init_tls']
                output = self.linked('wasm-ld', [obj], flags, reference)
                script = 'const fs=require("fs");const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports;e.__wasm_init_tls(65536);console.log(JSON.stringify([Object.keys(e).includes(process.argv[2]),e.get()]));'
                self.assertEqual(json.loads(self.checked(['node', '-e', script, output, entry])), [True, 5])
        for entry in ['__wasm_init_tls', '__tls_size', '__tls_align', '__heap_base', '__data_end']:
            for reference in self.refs():
                result, _ = self.link('wasm-ld', [obj], ['--entry=' + entry], reference=reference)
                self.assertNotEqual(result.returncode, 0)

    def test_F1290_macho_custom_cstrings_fold_by_output_namespace(self):
        source = '.text\n.globl _main\n_main:ret\n.section __TEXT,__cstring,cstring_literals\nl1:.asciz "hello"\n.section __TEXT,__mystr,cstring_literals\nl2:.asciz "hello"\n.section __TEXT,__swift5_reflstr,cstring_literals\nl3:.asciz "hello"\n.section __TEXT,__objc_methname,cstring_literals\nl4:.asciz "hello"\n.data\n.globl _pointers\n_pointers:.quad l1,l2,l3,l4\n.subsections_via_symbols\n'
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('strings-' + arch, source, arch + '-apple-macos13')
            for mode in [[], ['--no-separate-cstring-literal-sections'], ['--separate-cstring-literal-sections']]:
                observations = []
                for reference in self.refs():
                    output = self.linked('ld64.lld', [obj], ['-arch', arch, '-platform_version', 'macos', '13', '13', '-static', '-e', '_main', '-no_fixup_chains', *mode], reference)
                    image = macho(output)
                    pointers = struct.unpack_from('<4Q', image['sections']['__DATA', '__data'][3])
                    separate = mode == ['--separate-cstring-literal-sections']
                    self.assertEqual(pointers[0] == pointers[1] == pointers[2], not separate)
                    self.assertNotEqual(pointers[0], pointers[3])
                    for pointer in pointers:
                        target = next(row for row in image['sections'].values() if row[0] <= pointer < row[0] + row[1])
                        self.assertEqual(target[3][pointer - target[0]:pointer - target[0] + 6], b'hello\0')
                    facts = {str(name): (row[1], row[2] & 255, hashlib.sha256(row[3]).hexdigest()) for name, row in image['sections'].items() if name != ('__DATA', '__data')}
                    observations.append(facts)
                if len(observations) == 2:
                    self.assertEqual(*observations)
            regular = self.obj('regular-' + arch, '.text\n.globl _main\n_main:ret\n.section __TEXT,__objc_classname,regular\n.byte 99\n', arch + '-apple-macos13')
            for reference in self.refs():
                image = macho(self.linked('ld64.lld', [regular], ['-arch', arch, '-platform_version', 'macos', '13', '13', '-static', '-e', '_main'], reference))
                self.assertEqual(image['sections']['__TEXT', '__objc_classname'][3], b'c')

    def test_F1291_gnu_mingw_sysroot_does_not_reroot_tooldir(self):
        obj = self.obj('pe-entry', '.text\n.globl mainCRTStartup\nmainCRTStartup:call ExitProcess\n', 'x86_64-w64-mingw32')
        for sysroot in ['/nonexistent-bald-sysroot', str(self.root / 'sysroot')]:
            for reference in self.refs():
                driver = 'x86_64-w64-mingw32-ld' if reference else self.root / 'x86_64-w64-mingw32-ld'
                result = self.tool([driver, '--sysroot=' + sysroot, obj, '-lkernel32', '-o', self.root / 'mingw.exe'])
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                imports = self.checked(['llvm-readobj', '--coff-imports', self.root / 'mingw.exe'])
                self.assertIn(b'KERNEL32.dll', imports)
                self.assertIn(b'ExitProcess', imports)

    def test_F1295_mingw_shared_default_and_explicit_output_names(self):
        obj = self.obj('dll', '.text\n.globl DllMainCRTStartup\nDllMainCRTStartup:mov $1,%eax;ret\n', 'x86_64-w64-mingw32')
        for flavor in ['gnu', 'lld']:
            for dllflag in [[], ['--shared'], ['--dll']]:
                for explicit in [False, True]:
                    for reference in self.refs():
                        for filename in ['a.exe', 'a.dll', 'chosen.dll']:
                            (self.root / filename).unlink(missing_ok=True)
                        driver = ('x86_64-w64-mingw32-ld' if flavor == 'gnu' else reference_lld('ld.lld')) if reference else self.root / ('x86_64-w64-mingw32-ld' if flavor == 'gnu' else 'mingw-lld/ld.lld')
                        flags = ['-m', 'i386pep', *dllflag]
                        if not dllflag:
                            flags += ['-e', 'DllMainCRTStartup']
                        if explicit:
                            flags += ['-o', 'chosen.dll']
                        result = self.tool([driver, *flags, obj])
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                        name = 'chosen.dll' if explicit else 'a.dll' if flavor == 'lld' and dllflag else 'a.exe'
                        self.assertTrue((self.root / name).exists(), (flavor, dllflag, explicit, reference))
                        data = (self.root / name).read_bytes()
                        offset = struct.unpack_from('<I', data, 60)[0]
                        self.assertEqual(bool(struct.unpack_from('<H', data, offset + 22)[0] & 0x2000), bool(dllflag))


if __name__ == '__main__':
    unittest.main()
