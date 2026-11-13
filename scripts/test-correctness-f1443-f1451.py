#!/usr/bin/env python3
"""Ownership, output preservation and format compatibility regressions."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_pe_image import Pe

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Backlog(Audit):
    def compile_c(self, name, text, target, *flags):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['clang', '--target=' + target, '-O1', '-c', source, '-o', output, *flags])
        return output

    def test_F1443_excluded_ir_loser_does_not_hide_winner(self):
        for native in [False, True]:
            for strong in [False, True]:
                first = self.compile_c('first', ('' if strong else '__attribute__((weak)) ') +
                                       'int v=60; int f(void){return 1;}',
                                       'x86_64-linux-gnu', '-fPIC', *([] if native else ['-flto']))
                member = self.compile_c('member', '__attribute__((weak)) int v=260; '
                                        '__attribute__((weak)) int f(void){return 2;} '
                                        'int api2(void){return v+f();}',
                                        'x86_64-linux-gnu', '-fPIC', '-flto')
                archive = self.root / 'lib.a'
                # LLVM's archiver indexes the LLVM bitcode produced above even when
                # the host GNU ar has no compatible LTO plugin.
                self.checked(['llvm-ar', 'rcs', archive, member])
                for flavor in ['ld.lld', 'bald']:
                    for reference in ([False, True] if flavor == 'ld.lld' else [False]):
                        result, path = self.link(flavor, [first, archive],
                                                 ['-m', 'elf_x86_64', '-shared', '-u', 'api2', '--exclude-libs=ALL'],
                                                 reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        symbols = self.checked(['readelf', '--dyn-syms', path]).splitlines()
                        exported = {line.split()[-1] for line in symbols if line.split()}
                        self.assertEqual(b'v' in exported, flavor == 'ld.lld')
                        self.assertEqual(b'f' in exported, flavor == 'ld.lld')
                        self.assertNotIn(b'api2', exported)

    def test_F1444_chained_imports_coalesce_weak_providers(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.compile_c('use', 'long weakfn(long); long use(long x){return weakfn(x);}',
                                 arch + '-apple-macos11')
            tbd = self.root / 'libw.tbd'
            for weak_provider in [False, True]:
                tbd.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ ' + arch +
                               '-macos ]\ninstall-name: /libw.dylib\nexports:\n  - targets: [ ' +
                               arch + '-macos ]\n    ' + ('weak-symbols' if weak_provider else 'symbols') +
                               ': [ _weakfn ]\n...\n')
                for kind in ['-dylib', '-bundle']:
                    for flat in [False, True]:
                        for reference in [False, True]:
                            result, path = self.link('ld64.lld', [obj, tbd],
                                                     ['-arch', arch, '-platform_version', 'macos', '13', '13',
                                                      kind, '-undefined', 'dynamic_lookup',
                                                      *(['-flat_namespace'] if flat else [])],
                                                     reference=reference)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            dump = self.checked(['llvm-objdump', '--macho', '--chained-fixups', path])
                            # Weak definitions coalesce even under flat lookup;
                            # ordinary flat imports use the flat-lookup ordinal.
                            ordinal = -3 if weak_provider else -2 if flat else 1
                            self.assertIn(f'lib_ordinal = {ordinal} '.encode(), dump)
                            self.assertIn(b'weak_import = 0', dump)

    def test_F1445_symlinked_inputs_survive_failure(self):
        for target, flags in [('x86_64-linux-gnu', []),
                              ('x86_64-w64-windows-gnu', ['-m', 'i386pep', '--entry=_start'])]:
            for source in ['.globl _start\n_start: ret\n',
                           '.globl _start\n_start: call missing\n']:
                for cache in [False, True]:
                    obj = self.obj('input', source, target=target)
                    original = obj.read_bytes()
                    link = self.root / 'alias.o'
                    link.unlink(missing_ok=True)
                    link.symlink_to(obj.name)
                    result = self.tool([self.root / 'bald', '--no-fork', *flags, link, '-o', obj], cache=cache)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'same as output file', result.stderr)
                    self.assertEqual(obj.read_bytes(), original)

    def test_F1446_discarded_comdat_has_no_leader(self):
        obj = self.compile_c('discard', 'const char tbl[]="abc"; int mainCRTStartup(void){return 7;}',
                             'x86_64-pc-windows-msvc', '-fdata-sections')
        for reference in [False, True]:
            result, path = self.link('lld-link', [obj], ['/nodefaultlib', '/entry:mainCRTStartup',
                                    '/subsystem:console', '/discard-section:.rdata'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b'.rdata', Pe(path).sections)
            if reference:
                # LLD 23 crashes when a live relocation targets its discarded
                # COMDAT. Bald must diagnose it without reproducing that crash.
                continue
            use = self.obj('reference', '.data\n.quad tbl\n', target='x86_64-pc-windows-msvc')
            result, _ = self.link('lld-link', [obj, use], ['/nodefaultlib', '/entry:mainCRTStartup',
                                  '/subsystem:console', '/discard-section:.rdata'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'tbl', result.stderr)

    def test_F1446_plain_discard_keeps_undefined_global_policy(self):
        obj = self.compile_c('plain-discard', '#pragma section(".abc",read)\n'
                             '__declspec(allocate(".abc")) const int unused=4;'
                             'int mainCRTStartup(void){return 3;}', 'x86_64-pc-windows-msvc')
        for reference in [False, True]:
            result, _ = self.link('lld-link', [obj], ['/nodefaultlib', '/entry:mainCRTStartup',
                                  '/subsystem:console', '/discard-section:.abc'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'unused', result.stderr)

    def test_F1447_export_all_requires_mingw_in_either_option_order(self):
        obj = self.compile_c('exports', '__declspec(dllexport) int api(void){return 3;} '
                             'int helper(void){return 4;} int mainCRTStartup(void){return 0;}',
                             'x86_64-pc-windows-msvc')
        for flags in [['/export-all-symbols'], ['/export-all-symbols', '/lldmingw'],
                      ['/lldmingw', '/export-all-symbols']]:
            for reference in [False, True]:
                result, path = self.link('lld-link', [obj], ['/nodefaultlib', '/entry:mainCRTStartup',
                                        '/subsystem:console', *flags], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                exports = self.checked(['llvm-readobj', '--coff-exports', path])
                self.assertEqual(b'Name: helper' in exports, '/lldmingw' in flags)

    def test_F1448_fixup_exports_offer_decorated_imports(self):
        obj = self.compile_c('stdcall', 'int __stdcall SFun(int a,int b){return a-b;} '
                             'int __fastcall FFun(int a,int b){return a*b;}',
                             'i686-w64-windows-gnu')
        definition = self.root / 'exports.def'
        definition.write_text('LIBRARY sd.dll\nEXPORTS\n SFun\n FFun\n')
        library = self.root / 'libsd.a'
        result, _ = self.link('bald', [obj, definition], ['-m', 'i386pe', '-shared',
                               '--out-implib=' + str(library), '--entry=0'])
        self.assertEqual(result.returncode, 0, result.stderr)
        symbols = self.checked(['llvm-nm', library])
        for symbol in [b'_SFun@8', b'__imp__SFun@8', b'@FFun@8', b'__imp_@FFun@8']:
            self.assertIn(symbol, symbols)
        client = self.compile_c('client', 'int __fastcall FFun(int,int); '
                                'int __stdcall SFun(int,int); int start(void){return FFun(6,7)+SFun(3,2);}',
                                'i686-w64-windows-gnu')
        result, _ = self.link('lld-link', [client, library], ['/nodefaultlib', '/entry:start',
                              '/subsystem:console'])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_F1449_text_segment_does_not_set_pe_image_base(self):
        obj = self.obj('pe', '.globl start\nstart: ret\n', target='x86_64-w64-windows-gnu')
        for text in [['-Ttext-segment=0x140200000'], ['-Ttext-segment', '0x140200000'], ['--Ttext-segment=0x140200000']]:
            for options, base in [(text, 0x140000000),
                                  (['--image-base=0x150000000', *text], 0x150000000),
                                  ([*text, '--image-base=0x150000000'], 0x150000000)]:
                result, path = self.link('bald', [obj], ['-m', 'i386pep', '--entry=start', *options])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(Pe(path).base, base)

    def test_F1450_nonalloc_nobits_preserves_counter(self):
        obj = self.obj('nobits', '.globl _start\n.text\n_start: .byte 0xa1\n'
                       '.section .nl,"aw",@nobits\n.zero 32\n.data\n.long 0x7e675849\n')
        for kind in ['INFO', 'COPY', 'OVERLAY']:
            for address in ['', '0x100000']:
                script = self.root / 'script.ld'
                script.write_text('SECTIONS { .text 0x1000 : { *(.text) } .x ' + address +
                                  ' (' + kind + ') : { *(.nl) } .data : { *(.data) } }')
                for raw in [False, True]:
                    result, path = self.link('bald', [obj], ['-T', script, *
                                             (['--oformat=binary'] if raw else [])])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if raw:
                        self.assertEqual(path.read_bytes(), bytes.fromhex('a14958677e'))
                    else:
                        self.assertEqual(elf(path)['sections']['.data'][0][3], 0x1001)

    def test_F1450_mixed_inputs_still_advance_counter(self):
        obj = self.obj('mixed', '.globl _start\n.text\n_start:ret\n'
                       '.section .nl,"aw",@nobits\n.zero 32\n.data\n.long 42\n'
                       '.section .tail,"aw"\n.byte 7\n')
        for order in ['*(.nl) *(.data)', '*(.data) *(.nl)']:
            script = self.root / 'mixed.ld'
            script.write_text('SECTIONS { .text 0x1000 : { *(.text) } '
                              '.x 0x2000 (INFO) : { ' + order + ' } .tail : { *(.tail) } }')
            result, path = self.link('bald', [obj], ['-T', script])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(elf(path)['sections']['.tail'][0][3], 0x2024)

    def test_F1451_tls_vma_overlap_keeps_lma_checks(self):
        obj = self.obj('tls', '.globl _start\n.text\n_start:ret\n.section .x1,"aw"\n.long 5\n'
                       '.section .tl,"awT",@progbits\n.long 6\n')
        for start in ['0x50000', '0x50002']:
            for lma in ['0x60000', '0x50000']:
                script = self.root / 'script.ld'
                script.write_text('SECTIONS { .text 0x10000 : { *(.text) } '
                                  '.x 0x50000 : { *(.x1) } .y ' + start +
                                  ' : AT(' + lma + ') { *(.tl) } }')
                for reference in [False, True]:
                    result, _ = self.link('ld.lld', [obj], ['-T', script], reference=reference)
                    self.assertEqual(result.returncode == 0, lma == '0x60000' or reference, (reference, start, lma, result.stderr))


if __name__ == '__main__':
    unittest.main()
