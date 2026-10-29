#!/usr/bin/env python3
"""Driver, Darwin deployment/common and defsym witnesses F1197–F1233."""
from pathlib import Path
import json
import os
import shutil
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, elf, macho
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
SPLIT = '--split' in sys.argv
if SPLIT:
    sys.argv.remove('--split')


class Drivers(Audit):
    def setUp(self):
        super().setUp()
        if SPLIT:
            for alias, backend in [('bald', 'bald-elf'), ('ld.lld', 'bald-elf'), ('lld-link', 'bald-pe'), ('ld64.lld', 'bald-macho'), ('wasm-ld', 'bald-wasm')]:
                (self.root / alias).unlink()
                (self.root / alias).symlink_to(self.binary.parent / backend)

    def named(self, name, kind, reference=False):
        path = self.root / ('reference' if reference else 'candidate') / kind / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            if reference:
                target = Path(shutil.which('ld')) if kind.startswith('gnu') else reference_lld(kind)
            else:
                backend = {'gnu': 'bald-elf', 'gnu-pe': 'bald-pe', 'ld.lld': 'bald-elf', 'lld-link': 'bald-pe', 'ld64.lld': 'bald-macho', 'wasm-ld': 'bald-wasm'}[kind]
                target = self.binary.parent / backend if SPLIT else self.binary
            path.symlink_to(Path(target).resolve())
        return path

    def invoke(self, driver, flags, output, kind, reference=False, warm=False, extra_env=None):
        process = [] if reference else ([] if kind == 'wasm-ld' else ['--no-fork']) + ['--threads=1']
        if warm and not reference:
            process += ['--stats']
        env = dict(os.environ, BALD_CACHE=str(self.root / 'cache') if warm else 'off', ZERO_AR_DATE='1')
        if extra_env:
            env.update(extra_env)
        out = ['-out:' + str(output)] if kind == 'lld-link' else ['-o', str(output)]
        result = subprocess.run(list(map(str, [driver, *process, *flags, *out])), cwd=self.root, env=env, capture_output=True, timeout=90)
        if not reference and os.environ.get('BALD_COMPLETION_ROUTES'):
            with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'program': str(driver), 'status': result.returncode, 'stderr': result.stderr.decode(errors='replace')}) + '\n')
        return result

    def cobj(self, name, text, target='x86_64-pc-windows-msvc'):
        source = self.root / (name + '.c')
        source.write_text(text)
        obj = source.with_suffix('.o')
        self.checked(['clang', '--target=' + target, '-O1', '-c', source, '-o', obj])
        return obj

    def pe_facts(self, path):
        data = path.read_bytes()
        at = struct.unpack_from('<I', data, 60)[0] + 24
        self.assertEqual(struct.unpack_from('<H', data, at)[0], 0x20b)
        return {'os': struct.unpack_from('<HH', data, at + 40),
                'subsystem': struct.unpack_from('<H', data, at + 68)[0],
                'flags': struct.unpack_from('<H', data, at + 70)[0],
                'stack': struct.unpack_from('<Q', data, at + 72)[0],
                'base': struct.unpack_from('<Q', data, at + 24)[0]}

    def wine_return(self, image, code):
        if not shutil.which('wine'):
            self.skipTest('Wine is required for the PE execution witness')
        result = subprocess.run(['wine', str(image)], cwd=self.root, env=dict(os.environ, WINEDEBUG='-all'), capture_output=True, timeout=90)
        self.assertEqual(result.returncode, code, result.stderr.decode(errors='replace'))

    def test_f1197_versioned_coff_and_plain_link_use_real_lld_defaults(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 7;}')
        flags = ['-entry:mainCRTStartup', '-subsystem:console', '-nodefaultlib', obj]
        for name in ['lld-link-23', 'lld-link-18.exe', 'link']:
            facts = []
            for reference in [True, False]:
                out = self.root / 'coff.exe'
                result = self.invoke(self.named(name, 'lld-link', reference), flags, out, 'lld-link', reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                facts.append(self.pe_facts(out))
                self.assertEqual(facts[-1]['os'], (6, 0))
                self.assertEqual(facts[-1]['stack'], 0x100000)
                self.assertTrue(facts[-1]['flags'] & 0x8000)
            self.assertEqual(facts[0], facts[1])
        self.wine_return(self.root / 'coff.exe', 7)
        for reference in [True, False]:
            driver = self.named('link', 'lld-link', reference)
            result = self.invoke(driver, [*flags, '-o', 'missing-operand.exe'], self.root / 'ignored.exe', 'lld-link', reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('ignoring unknown argument', result.stderr.decode())

    def test_f1197_versioned_response_quoting_and_link_environment(self):
        obj = self.cobj('entry with space', 'int mainCRTStartup(void){return 7;}')
        rsp = self.root / 'windows.rsp'
        rsp.write_text(f'-entry:mainCRTStartup -subsystem:console -nodefaultlib "{obj}"')
        for reference in [True, False]:
            out = self.root / 'response image.exe'
            driver = self.named('lld-link-23.exe', 'lld-link', reference)
            env = {'LINK': '-stack:0x400000', '_LINK_': '-tsaware:no'}
            result = self.invoke(driver, ['@' + str(rsp)], out, 'lld-link', reference, extra_env=env)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            facts = self.pe_facts(out)
            self.assertEqual(facts['stack'], 0x400000)
            self.assertFalse(facts['flags'] & 0x8000)
        missing = self.cobj('undefined', 'int missing(void);int mainCRTStartup(void){return missing();}')
        for reference in [True, False]:
            result = self.invoke(self.named('lld-link-23', 'lld-link', reference), ['-entry:mainCRTStartup', '-subsystem:console', '-nodefaultlib', '-force:unresolved', missing], self.root / 'inspection.exe', 'lld-link', reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn('undefined symbol', result.stderr.decode())

    def test_f1198_versioned_wasm_and_ld_wasm_execute_and_retain(self):
        obj = self.cobj('wasm', 'int g=5;int foo(void){return g;}', 'wasm32-unknown-unknown')
        for name in ['wasm-ld-23', 'wasm-ld-18.exe', 'ld-wasm']:
            out = self.root / 'module.wasm'
            # LLVM's canonical Wasm driver is the behavioral oracle for ld-wasm too.
            reference = self.invoke(reference_lld('wasm-ld'), ['--no-entry', '--export=foo', obj], out, 'wasm-ld', True)
            self.assertEqual(reference.returncode, 0, reference.stderr.decode())
            for _ in range(2):
                result = self.invoke(self.named(name, 'wasm-ld'), ['--no-entry', '--export=foo', obj], out, 'wasm-ld', warm=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.checked(['node', '-e', "const fs=require('fs');WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(x=>{if(x.instance.exports.foo()!==5)process.exit(1)})", out])

    def stub(self, arch):
        lib = self.root / 'sdk/usr/lib/libSystem.tbd'
        lib.parent.mkdir(parents=True, exist_ok=True)
        lib.write_text(f'''--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n''')
        return lib

    def deployment(self, image):
        raw = next(raw for cmd, raw in macho(image)['commands'] if cmd == 0x32)
        return struct.unpack_from('<III', raw, 8)

    def test_f1201_ld_accepts_darwin_lines_but_gnu_stays_strict(self):
        obj = self.cobj('darwin', 'int main(void){return 7;}', 'x86_64-apple-macos11')
        lib = self.stub('x86_64')
        flags = ['-arch', 'x86_64', '-platform_version', 'macos', '11', '12', '-dynamic', '-dead_strip', obj, lib]
        for name in ['ld', 'x86_64-apple-darwin20.4-ld', 'ld64.lld-23']:
            for reference in [True, False]:
                driver = reference_lld('ld64.lld') if reference else self.named(name, 'ld64.lld')
                out = self.root / 'darwin'
                result = self.invoke(driver, flags, out, 'ld64.lld', reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(self.deployment(out), (1, 11 << 16, 12 << 16))
        invalid = self.invoke(self.named('ld64.lld-23', 'ld64.lld'), ['--gc-sections', *flags], self.root / 'bad', 'ld64.lld')
        self.assertNotEqual(invalid.returncode, 0)
        elf_obj = self.obj('elf-control', '.globl _start\n_start:mov $60,%eax\nmov $7,%edi\nsyscall\n')
        good = self.invoke(self.named('ld', 'gnu'), ['--gc-sections', elf_obj], self.root / 'gnu-control', 'gnu')
        self.assertEqual(good.returncode, 0, good.stderr.decode())
        self.assertEqual(self.tool([self.root / 'gnu-control']).returncode, 7)

    def test_f1207_gnu_last_emulation_wins_and_coff_conversion_is_diagnosed(self):
        obj = self.obj('entry', '.globl _start\n_start:mov $60,%eax\nmov $7,%edi\nsyscall\n')
        for reference in [True, False]:
            out = self.root / 'elf-choice'
            flags = ['-m', 'i386pep', '-m', 'elf_x86_64', obj]
            result = self.invoke(self.named('ld', 'gnu', reference), flags, out, 'gnu', reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(out.read_bytes()[:4], b'\x7fELF')
            self.assertEqual(self.tool([out]).returncode, 7)
        coff = self.cobj('coff', 'int mainCRTStartup(void){return 7;}')
        for reference in [True, False]:
            out = self.root / 'pe-choice'
            result = self.invoke(self.named('ld', 'gnu-pe', reference), ['-melf_x86_64', '-mi386pep', '-e', 'mainCRTStartup', coff], out, 'gnu', reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(self.pe_facts(out)['subsystem'], 3)
        result = self.invoke(self.named('ld', 'gnu-pe'), ['-mi386pep', '-melf_x86_64', '-e', 'mainCRTStartup', coff], self.root / 'unsupported', 'gnu')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot convert COFF inputs to ELF', result.stderr.decode())
        for flags in [['-m', 'elf_x86_64', '-m', 'i386pep'], ['-m', 'i386pep', '-m', 'elf_x86_64']]:
            for reference in [True, False]:
                result = self.invoke(self.named('ld.lld', 'ld.lld', reference), [*flags, coff], self.root / 'lld-foreign', 'ld.lld', reference)
                self.assertNotEqual(result.returncode, 0)

    def test_f1209_legacy_target_and_actual_clang_ld_path(self):
        obj = self.cobj('darwin', 'int main(void){return 7;}', 'x86_64-apple-macos11')
        lib = self.stub('x86_64')
        driver = self.named('ld64.lld', 'ld64.lld')
        out = self.root / 'legacy'
        for options in [['-macosx_version_min', '11', '-sdk_version', '12'], ['-sdk_version', '12', '-macosx_version_min', '11']]:
            for _ in range(2):
                result = self.invoke(driver, ['-arch', 'x86_64', *options, obj, lib], out, 'ld64.lld', warm=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(self.deployment(out), (1, 11 << 16, 12 << 16))
        command = ['clang', '--target=x86_64-apple-macos11', '--ld-path=' + str(self.named('ld', 'ld64.lld')), '-isysroot', self.root / 'sdk', obj, '-o', out]
        result = self.tool(command)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(self.deployment(out)[:2], (1, 11 << 16))

    def test_f1218_tooldir_and_cygwin_select_pe_without_m(self):
        obj = self.cobj('entry', 'int mainCRTStartup(void){return 7;}', 'x86_64-w64-windows-gnu')
        for name in ['tc/x86_64-w64-mingw32/bin/ld', 'tc/x86_64-w64-mingw32/bin/ld.bfd', 'x86_64-pc-cygwin-ld']:
            expected = None
            for reference in [True, False]:
                flags = ['-e', 'mainCRTStartup', '-subsystem', 'windows', '-stack', '0x400000', '-image-base', '0x150000000', obj]
                if reference:
                    flags = ['-m', 'i386pep', *flags]
                out = self.root / 'tooldir.exe'
                result = self.invoke(self.named(name, 'gnu-pe', reference), flags, out, 'gnu', reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                facts = self.pe_facts(out)
                self.assertEqual((facts['subsystem'], facts['stack'], facts['base']), (2, 0x400000, 0x150000000))
                if expected is not None:
                    self.assertEqual(facts, expected)
                expected = facts
        self.wine_return(self.root / 'tooldir.exe', 7)

    def test_f1230_unspaced_wrappers_values_demand_and_runtime(self):
        obj = self.obj('wrappers', '.globl _start\n_start:mov vals(%rip),%edi\nadd vals+8(%rip),%edi\nadd vals+16(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nvals:.quad b,c,d\n')
        flags = ['--defsym', 'HIDDEN(b=2)', '--defsym', 'PROVIDE(c=3)', '--defsym', 'PROVIDE_HIDDEN(d=4)', obj]
        for reference in [True, False]:
            out = self.root / 'wrappers'
            result = self.invoke(self.named('ld', 'gnu', reference), flags, out, 'gnu', reference, warm=not reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(elf(out)['sections']['.data'][1], struct.pack('<QQQ', 2, 3, 4))
            self.assertEqual(self.tool([out]).returncode, 9)
        unused = self.invoke(self.named('ld', 'gnu'), ['--defsym', 'PROVIDE(unused=123)', obj, '--defsym', 'b=2', '--defsym', 'c=3', '--defsym', 'd=4'], self.root / 'unused', 'gnu')
        self.assertEqual(unused.returncode, 0, unused.stderr.decode())
        self.assertNotIn('unused', self.checked(['nm', self.root / 'unused']).decode())

    def test_f1233_partial_commons_derive_and_cap_alignment(self):
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('commons', '.comm _y,1,0\n.comm _x,1000\n.comm _z,24\n.globl _main\n.text\n_main:ret\n', arch + '-apple-macos11')
            base = ['-arch', arch, '-platform_version', 'macos', '11', '11']
            for cap, alignment in [(None, 32), ('10', 16)]:
                options = [] if cap is None else ['-max_default_common_align', cap]
                partial = self.root / 'partial.o'
                for _ in range(2):
                    result = self.invoke(self.named('ld64.lld', 'ld64.lld'), [*base, '-r', '-d', *options, obj], partial, 'ld64.lld', warm=True)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(macho(partial)['symbols']['_z'][3] % alignment, 0)
                for objects in [[obj], [partial]]:
                    result = self.invoke(reference_lld('ld64.lld'), [*base, '-e', '_main', *options, *objects], self.root / 'final', 'ld64.lld', True)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    self.assertEqual(macho(self.root / 'final')['symbols']['_z'][3] % alignment, 0)
            first = self.obj('first', '.comm _cm,1000\n', arch + '-apple-macos11')
            second = self.obj('second', '.comm _cm,400,2\n', arch + '-apple-macos11')
            for objects in [[first, second], [second, first]]:
                partial = self.root / 'merged.o'
                result = self.invoke(self.named('ld64.lld', 'ld64.lld'), [*base, '-r', *objects], partial, 'ld64.lld')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                symbol = macho(partial)['symbols']['_cm']
                self.assertEqual((symbol[2] >> 8 & 15, symbol[3]), (10, 1000))


    def test_f1221_lld_builtin_addresses_precede_defaults_and_retain(self):
        source = self.root / 'layout.c'
        source.write_text('int g=1; const int r=5; char bss[3]; const long probeR __attribute__((section(".probeR"),used))=9; long probeW __attribute__((section(".probeW"),used))=11; void _start(void){__asm__("mov $60,%eax; mov g(%rip),%edi; add r(%rip),%edi; syscall");}\n')
        obj = source.with_suffix('.o')
        self.checked(['gcc', '-O1', '-fcf-protection=branch', '-fno-asynchronous-unwind-tables', '-c', source, '-o', obj])
        cases = [
            ['-Ttext=0x500000', '-Tdata=0x600000'],
            ['-Tdata=0x800000'], ['-Tbss=0x800000'], ['-Ttext=0x500000'],
            ['-Ttext=0x600000', '-Tdata=0x500000'],
            ['--section-start=.probeR=0x800000'], ['--section-start=.probeW=0x800000'],
            ['-Tdata=0x600000', '-Tbss=0x700000'],
            ['--image-base=0x10000', '-Tdata=0x20000'],
        ]
        def facts(path):
            image = elf(path)
            sections = {name: (header[3], header[4], header[5]) for name, (header, _) in image['sections'].items() if header[2] & 2}
            raw = path.read_bytes()
            phoff = struct.unpack_from('<Q', raw, 32)[0]
            count = struct.unpack_from('<H', raw, 56)[0]
            loads = [struct.unpack_from('<IIQQQQQQ', raw, phoff + index * 56) for index in range(count) if struct.unpack_from('<I', raw, phoff + index * 56)[0] == 1]
            # NOBITS-only LOADs name no file bytes. Check congruence and
            # compare their memory mapping while retaining Bald's objcopy-safe offset.
            for load in loads:
                self.assertEqual(load[2] % max(1, load[7]), load[3] % max(1, load[7]))
            loads = [(*load[:2], 0, *load[3:]) if load[5] == 0 else load for load in loads]
            return sections, loads, struct.unpack_from('<Q', raw, 24)[0]
        for flags in cases:
            reference = self.root / 'reference-layout'
            linked = self.invoke(reference_lld('ld.lld'), [*flags, obj], reference, 'ld.lld', True)
            self.assertEqual(linked.returncode, 0, linked.stderr.decode())
            expected = facts(reference)
            for _ in range(2):
                image = self.root / 'retained-layout'
                linked = self.invoke(self.named('ld.lld', 'ld.lld'), [*flags, obj], image, 'ld.lld', warm=True)
                self.assertEqual(linked.returncode, 0, (flags, linked.stderr.decode()))
                self.assertEqual(facts(image), expected, flags)
                self.assertEqual(self.tool([image]).returncode, 6, flags)

        for flags in [['--section-start=.probeW=0x10000', '-Tdata=0x20000'], ['-Tbss=0x10000'], ['-Ttext=0x1000']]:
            for reference in [True, False]:
                driver = reference_lld('ld.lld') if reference else self.named('ld.lld', 'ld.lld')
                refused = self.invoke(driver, [*flags, obj], self.root / 'low-refused', 'ld.lld', reference)
                self.assertNotEqual(refused.returncode, 0, (flags, refused.stderr.decode()))
                self.assertIn('image base', refused.stderr.decode())
            reference_image = self.root / 'low-reference'
            linked = self.invoke(reference_lld('ld.lld'), ['--noinhibit-exec', *flags, obj], reference_image, 'ld.lld', True)
            self.assertEqual(linked.returncode, 0, linked.stderr.decode())
            for _ in range(2):
                image = self.root / 'low-inspection'
                linked = self.invoke(self.named('ld.lld', 'ld.lld'), ['--noinhibit-exec', *flags, obj], image, 'ld.lld', warm=True)
                self.assertEqual(linked.returncode, 0, (flags, linked.stderr.decode()))
                self.assertEqual(facts(image), facts(reference_image), flags)


if __name__ == '__main__':
    unittest.main()
