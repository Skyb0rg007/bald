#!/usr/bin/env python3
"""F606/F607/F608/F610: LTO section and export policies, plus F630 controls."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf, macho
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
PLUGIN = '/usr/lib/llvm-18/lib/LLVMgold.so'
LIBRARY = '/usr/lib/llvm-18/lib/libLTO.so'


class Policies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f606-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ['ld', 'ld.lld', 'ld64.lld']:
            (self.root / name).symlink_to(BINARY.with_name('bald-macho') if name == 'ld64.lld' else BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        (self.root / 'libSystem.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ _unused ]\n...\n')

    def tool(self, args, success=True):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=90)
        if success is not None:
            self.assertEqual(result.returncode == 0, success,
                             (args, result.stdout, result.stderr))
        self.assertNotIn(b'panicked at', result.stderr)
        return result

    def obj(self, name, source, target='x86_64-linux-gnu', thin=False, native=False, cxx=False):
        path = self.root / (name + ('.cc' if cxx else '.c'))
        path.write_text(source)
        output = path.with_suffix('.o')
        self.tool(['clang-18', '-target', target, '-O2', '-fno-builtin', '-fPIC',
                   *([] if native else ['-flto=thin' if thin else '-flto']),
                   '-c', path, '-o', output])
        return output

    def elink(self, inputs, flags=(), reference=False, gnu=False, lto=True, success=True):
        flavor = 'ld' if gnu else 'ld.lld'
        linker = (Path('/usr/bin/ld') if gnu else reference_lld('ld.lld')) if reference else self.root / flavor
        output = self.root / 'out.elf'
        self.tool([linker, *(['-plugin', PLUGIN] if lto and (gnu or not reference) else []),
                   *flags, *inputs, '-o', output], success)
        return output

    def dynamic_names(self, output):
        result = self.tool(['nm', '-D', '--defined-only', '-P', output])
        return {line.split()[0].split(b'@')[0] for line in result.stdout.splitlines()}

    def test_F606_partial_lto_keeps_individual_sections_and_gc_units(self):
        for thin in [False, True]:
            obj = self.obj('partial', 'int pub(void){return 7;} int unused_fn(void){return 9;} int gv=3;', thin=thin)
            start = self.obj('start', 'int pub(void); void _start(void){long x=pub()!=7; __asm__ volatile("syscall"::"a"(60L),"D"(x):"rcx","r11","memory");__builtin_unreachable();}', native=True)
            for gnu in [False, True]:
                facts = []
                for reference in [True, False]:
                    partial = self.elink([obj], ['-r'], reference, gnu)
                    names = elf(partial)['sections']
                    if not gnu:
                        self.assertIn('.text.pub', names)
                        self.assertIn('.text.unused_fn', names)
                        self.assertIn('.data.gv', names)
                    saved = self.root / 'partial.o'
                    saved.write_bytes(partial.read_bytes())
                    final = self.elink([start, saved], ['--gc-sections'], reference, gnu, lto=False)
                    self.assertEqual(self.tool([final], success=None).returncode, 0)
                    symbols = self.tool(['nm', final]).stdout
                    facts.append((sorted(n for n in names if n.startswith(('.text', '.data'))), b' unused_fn\n' in symbols))
                self.assertEqual(*facts)

    def test_F608_dynamic_only_omittable_symbols_do_not_leak(self):
        source = 'inline __attribute__((noinline)) int inl(int x){return x*3;} int pub(int x){return inl(x);} int gv=7;'
        native = self.obj('caller', 'extern int call(int) __asm__("_Z3inli"); int native_pub(int x){return call(x);}', native=True)
        for thin in [False, True]:
            obj = self.obj('inline', source, thin=thin, cxx=True)
            for gnu in [False, True]:
                for with_native in [False, True]:
                    for reference in [True, False]:
                        output = self.elink([obj, *([native] if with_native else [])], ['-shared'], reference, gnu)
                        names = self.dynamic_names(output)
                        self.assertIn(b'_Z3pubi', names)
                        self.assertIn(b'gv', names)
                        self.assertEqual(b'_Z3inli' in names, with_native)

    def test_F607_macho_omittable_inline_is_hidden_unless_native_uses_it(self):
        source = 'inline __attribute__((noinline)) int inl(int x){return x*3;} int pub(int x){return inl(x);}'
        for arch in ['x86_64', 'arm64']:
            target = arch + '-apple-macos11'
            (self.root / 'libSystem.tbd').write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ ' + arch + '-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ ' + arch + '-macos ]\n    symbols: [ _unused ]\n...\n')
            native = self.obj('native-' + arch, 'extern int call(int) __asm__("__Z3inli"); int native_pub(int x){return call(x);}', target, native=True)
            for thin in [False, True]:
                obj = self.obj('inline-' + arch, source, target, thin=thin, cxx=True)
                for with_native in [False, True]:
                    facts = []
                    for reference in [True, False]:
                        linker = reference_lld('ld64.lld') if reference else self.root / 'ld64.lld'
                        output = self.root / 'out.dylib'
                        self.tool([linker, '-arch', arch, '-platform_version', 'macos', '11', '11', '-dylib',
                                   '-L' + str(self.root), '-lSystem', *([] if reference else ['--lto-library', LIBRARY]),
                                   obj, *([native] if with_native else []), '-o', output])
                        symbols = macho(output)['symbols']
                        self.assertIn('__Z3pubi', symbols)
                        inline = symbols.get('__Z3inli')
                        facts.append(bool(inline and inline[0] & 1 and not inline[0] & 0x10))
                    self.assertEqual(*facts, (arch, thin, with_native))
                    self.assertEqual(facts[0], with_native)

    def test_F610_mingw_implicit_exports_keep_ir_and_respect_opt_out(self):
        source = 'int pubfn(int x){return x*2;} int pubdata=7; int usepriv(int x){return x+1;} int DllMainCRTStartup(void*a,unsigned b,void*c){return 1;}'
        for thin in [False, True]:
            for exported in [False, True]:
                obj = self.obj('dll', source + (' __declspec(dllexport) int only(void){return 9;}' if exported else ''), 'x86_64-w64-windows-gnu', thin=thin)
                native = self.obj('native', 'int native_fn(void){return 3;}', 'x86_64-w64-windows-gnu', native=True)
                for excluded in [False, True]:
                    facts = []
                    for reference in [True, False]:
                        linker = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                        output = self.root / 'out.dll'
                        self.tool([linker, '-m', 'i386pep', '--shared', '-e', 'DllMainCRTStartup',
                                   *(['--exclude-all-symbols'] if excluded else []),
                                   *([] if reference else ['--lto-library=' + LIBRARY]), obj, native, '-o', output])
                        report = self.tool(['llvm-readobj-18', '--coff-exports', output]).stdout
                        names = set(re.findall(rb'^  Name: (.+)$', report, re.M))
                        facts.append(names)
                    self.assertEqual(*facts)
                    self.assertEqual(b'pubfn' in facts[0], not exported and not excluded)
                    if exported:
                        self.assertIn(b'only', facts[0])

    def test_F614_nobits_inputs_keep_their_type_in_lld_with_data_commands(self):
        source = self.root / 'bss.s'
        source.write_text('.globl _start\n.text\n_start:mov datum(%rip),%eax\ncmp $7,%eax\nsetne %dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall\n.data\n.balign 8\ndatum:.quad 7\n.bss\n.balign 8\n.zero 16\n.section .tdata,"awT",@progbits\n.balign 8\n.quad 9\n.section .tbss,"awT",@nobits\n.balign 8\n.zero 16\n')
        obj = self.root / 'bss.o'
        self.tool(['as', source, '-o', obj])
        for first in [False, True]:
            body = 'SHORT(0x2222) *({name})' if first else '*({name}) SHORT(0x2222)'
            script = self.root / 'bss.ld'
            script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } .tdata : { *(.tdata) } .tbss : { ' + body.format(name='.tbss') + ' } . = ALIGN(0x1000); .bss : { ' + body.format(name='.bss') + ' } }')
            for gnu in [False, True]:
                facts = []
                for reference in [True, False]:
                    output = self.elink([obj], ['-T', script], reference, gnu, lto=False)
                    image = elf(output)
                    facts.append([(image['sections'][name][0][1], image['sections'][name][0][5], image['sections'][name][0][8]) for name in ['.bss', '.tbss']])
                    self.assertTrue(all(kind == (1 if gnu else 8) for kind, _, _ in facts[-1]), (first, gnu, reference, facts[-1]))
                    if gnu:
                        facts[-1].extend(image['sections'][name][1] for name in ['.bss', '.tbss'])
                    self.assertEqual(self.tool([output], success=None).returncode, 0, (first, gnu, reference))
                self.assertEqual(*facts)

    def test_F630_allocated_compression_is_rejected_only_when_requested(self):
        obj = self.obj('ordinary', 'int x=3; int z; int _start(void){return x+z;}', native=True)
        for gnu in [False, True]:
            for flags, valid in [(['--compress-sections=.text=zlib'], gnu),
                                 (['--compress-sections=.bss=zlib'], gnu),
                                 (['--compress-sections=.text=none'], True),
                                 (['--compress-sections=.debug*=zlib'], True)]:
                # GNU reference has no --compress-sections extension.
                for reference in ([False] if gnu else [True, False]):
                    self.elink([obj], flags, reference, gnu, lto=False, success=valid)


if __name__ == '__main__':
    unittest.main()
