#!/usr/bin/env python3
"""Independent ELF resolution regressions for the remaining41 campaign."""
from pathlib import Path
import json
import os
import shutil
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from correctness_remaining41_resolve_support import versioned_symbols
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class Resolve(Audit):
    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        self.refs = self.root / 'refs'
        self.refs.mkdir()
        (self.refs / 'ld').symlink_to(shutil.which('ld'))
        (self.refs / 'ld.lld').symlink_to(reference_lld('ld.lld'))

    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def cc(self, name, text, flags=()):
        source = self.root / (name + '.c')
        source.write_text(text)
        output = source.with_suffix('.o')
        self.checked(['gcc', '-c', *flags, source, '-o', output])
        return output

    def archive(self, name, *objects):
        path = self.root / (name + '.a')
        self.checked(['ar', 'rcs', path, *objects])
        return path

    def exe(self, objects, flags=(), reference=False, flavor='bald', output='program', warm=False, success=True):
        directory = self.refs if reference else self.root
        command = ['gcc', '-B' + str(directory) + '/', *(['-fuse-ld=lld'] if flavor == 'ld.lld' else []), *flags, *objects, '-o', self.root / output]
        if not reference:
            command += ['-Wl,--no-fork,--threads=1']
        if warm:
            command += ['-Wl,--stats,--incremental']
        result = self.tool(command, cache=warm)
        if warm and os.environ.get('BALD_COMPLETION_ROUTES'):
            with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                stream.write(json.dumps({'test': self.id(), 'status': result.returncode, 'stderr': result.stderr.decode(errors='replace'), 'command': list(map(str, command))}) + '\n')
        if success is not None:
            self.assertEqual(result.returncode == 0, success, result.stderr.decode(errors='replace'))
        if not reference and not warm and result.returncode == 0:
            retained, _ = self.exe(objects, flags, reference, flavor, output, True)
            fresh_command = [*command]
            fresh_command[fresh_command.index('-o') + 1] = self.root / 'fresh' / output
            fresh_command += ['-Wl,--incremental']
            fresh = self.tool(fresh_command)
            self.assertEqual(fresh.returncode, 0, fresh.stderr.decode(errors='replace'))
            expected_bytes = (self.root / 'fresh' / output).read_bytes()
            self.assertEqual(retained.read_bytes(), expected_bytes)
            self.exe(objects, flags, reference, flavor, output, True)
            self.assertEqual(retained.read_bytes(), expected_bytes)
        return self.root / output, result

    def provider(self, name, text):
        obj = self.cc(name, text, ['-fPIC'])
        path, _ = self.exe([obj], ['-shared', '-Wl,-soname,lib' + name + '.so'], reference=True, output='lib' + name + '.so')
        return path

    def run_image(self, path):
        return self.tool(['env', 'LD_LIBRARY_PATH=' + str(self.root), path])

    def link_ok(self, flavor, objects, flags=(), reference=False):
        if not reference:
            path, _ = self.compare(flavor, objects, flags)
            self.compare(flavor, objects, flags)
            return path
        result, path = self.link(flavor, objects, flags, reference=reference)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return path

    def entry(self):
        return self.obj('main', '.globl _start\n_start: ret\n')

    def test_f1241_real_forced_root_extracts_original(self):
        main = self.entry()
        original = self.obj('original', '.text\n.globl foo\nfoo: ret\n')
        wrapper = self.obj('wrapper', '.text\n.globl __wrap_foo\n__wrap_foo: ret\n')
        archive = self.archive('wrapped', original, wrapper)
        for reference in self.arms():
            for gc in [[], ['--gc-sections']]:
                path = self.link_ok('ld.lld', [main, archive], ['--wrap=foo', '-u', '__real_foo', *gc], reference)
                self.assertNotEqual(Elf(path).symbols()['foo'][4], 0)

    def test_f1246_later_incompatible_dso_definition_does_not_export(self):
        lib = self.provider('different-type', 'int status(void){return 7;} int lib_call(void){return status();}')
        main = self.cc('typed-main', 'int status=5; int lib_call(void); int main(){return status+lib_call()==12?42:3;}')
        for reference in self.arms():
            for extra in [[], ['-Wl,--gc-sections,--gc-keep-exported']]:
                path, _ = self.exe([main, lib], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root), *extra], reference)
                self.assertNotIn('status', Elf(path).symbols(dynamic=True))
                run = self.run_image(path)
                self.assertEqual(run.returncode, 42, run.stderr)

    def test_f1247_weak_before_archive_then_dso_extracts(self):
        lib = self.provider('hook', 'int hook(void); int lib_call(void){return hook();}')
        hook = self.cc('hook', 'int hook(void){return 42;}')
        main = self.cc('weak-main', 'int hook(void) __attribute__((weak)); int lib_call(void); int main(){return hook&&lib_call()==42?42:3;}')
        archive = self.archive('hook', hook)
        for reference in self.arms():
            path, _ = self.exe([main, archive, lib], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference, 'ld.lld')
            self.assertNotEqual(Elf(path).symbols()['hook'][4], 0)
            self.assertIn('hook', Elf(path).symbols(dynamic=True))
            self.assertEqual(self.run_image(path).returncode, 42)

        raw_main = self.obj('raw-weak-main', '.globl _start\n_start: ret\n.weak hook\n.data\n.quad hook\n')
        for reference in self.arms():
            path = self.link_ok('ld.lld', [raw_main, archive, lib], reference=reference)
            self.assertNotEqual(Elf(path).symbols()['hook'][4], 0)

    def test_f1251_tls_dso_does_not_displace_regular_common(self):
        lib = self.provider('tls-common', '__thread int xv=9; int lib_get(void){return xv;}')
        main = self.cc('common-tls-main', 'int xv; int lib_get(void); int main(){xv=5;return xv==5&&lib_get()==9?42:3;}', ['-fcommon'])
        for reference in self.arms():
            path, _ = self.exe([main, lib], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference)
            self.assertNotEqual(Elf(path).symbols()['xv'][4], 0)
            self.assertEqual(self.run_image(path).returncode, 42)

    def test_f1252_forced_undefined_does_not_satisfy_lld_dso(self):
        lib = self.provider('missing', 'extern int xb; int *read_xb(void){return &xb;}')
        main = self.entry()
        for reference in self.arms():
            result, _ = self.link('ld.lld', [main, lib], ['-u', 'xb'], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('xb', result.stderr.decode())
            self.link_ok('bald', [main, lib], ['-u', 'xb'], reference)

    def test_f1253_provide_before_reference_does_not_preempt_archive(self):
        main = self.obj('demand', '.globl _start\n_start: ret\n.data\n.quad xa\n')
        definition = self.obj('definition', '.data\n.globl xa\nxa: .quad 0x111\n')
        archive = self.archive('definition', definition)
        script = self.root / 'provide.t'
        script.write_text('SECTIONS { .text : { *(.text) } .data : { *(.data) } PROVIDE(xa = 0x1234); }\n')
        for reference in self.arms():
            path = self.link_ok('bald', ['-T', script, main, archive], reference=reference)
            self.assertNotEqual(Elf(path).symbols()['xa'][0], 0x1234)
            path = self.link_ok('bald', [main, '-T', script, archive], reference=reference)
            self.assertEqual(Elf(path).symbols()['xa'][0], 0x1234)

        helper = self.obj('provide-helper', '.text\n.globl helper\nhelper: ret\n.data\n.quad xa\n')
        helpers = self.archive('provide-helpers', helper)
        selected = self.obj('provide-caller', '.globl _start\n_start: call helper; ret\n')
        for reference in self.arms():
            path = self.link_ok('bald', [selected, helpers, '-T', script, archive], reference=reference)
            self.assertEqual(Elf(path).symbols()['xa'][0], 0x1234)
            path = self.link_ok('bald', [helpers, '-T', script, main, archive], reference=reference)
            self.assertNotEqual(Elf(path).symbols()['xa'][0], 0x1234)

    def test_f1254_implicit_assignments_preempt_later_archive(self):
        main = self.obj('implicit-demand', '.globl _start\n_start: ret\n.data\n.quad xa\n')
        definition = self.obj('constructor', '.data\n.globl xa\nxa: .quad 0x111\n.section .init_array,"aw"\n.quad 0x77\n')
        archive = self.archive('constructor', definition)
        script = self.root / 'implicit.t'
        for source in ['xa = 0x1234;', 'HIDDEN(xa = 0x1234);', 'PROVIDE(xa = 0x1234);', 'PROVIDE_HIDDEN(xa = 0x1234);']:
            script.write_text(source + '\n')
            for reference in self.arms():
                path = self.link_ok('bald', [main, script, archive], reference=reference)
                image = Elf(path)
                self.assertEqual(image.symbols()['xa'][0], 0x1234)
                self.assertEqual(image.sections.get('.init_array', (0,)*6)[5], 0)

        script.write_text('SECTIONS { xa = 0x1234; } INSERT AFTER .text;\n')
        for reference in self.arms():
            path = self.link_ok('bald', [main, script, archive], reference=reference)
            self.assertEqual(Elf(path).symbols()['xa'][0], 0x1234)
            self.assertNotIn('.init_array', Elf(path).sections)

    def test_f1255_weak_default_versions_lose_to_strong(self):
        strong = self.obj('strong-version', '.data\n.globl xa_1\nxa_1: .quad 1\n.symver xa_1, xa@@V1\n')
        weak = self.obj('weak-version', '.data\n.weak xa_2\nxa_2: .quad 2\n.symver xa_2, xa@@V2\n')
        script = self.root / 'versions.map'
        script.write_text('V1 { global: xa*; }; V2 { global: xa*; } V1;\n')
        for flavor in ['bald', 'ld.lld']:
            for order in [[strong, weak], [weak, strong]]:
                expected = None
                for reference in self.arms():
                    path = self.link_ok(flavor, order, ['-shared', '--version-script=' + str(script)], reference)
                    image = Elf(path)
                    symbols = image.symbols()
                    facts = versioned_symbols(image)
                    if reference: expected = facts
                    else: self.assertEqual(facts, expected, (flavor, [p.name for p in order]))
        version_main = self.cc('version-main', r'extern long v1,v2; __asm__(".symver v1,xa@V1\n.symver v2,xa@V2"); int main(){return (int)(v1*10+v2);}')
        for flavor in ['bald', 'ld.lld']:
            for order in [[strong, weak], [weak, strong]]:
                expected = None
                for reference in self.arms():
                    path, linked = self.exe([version_main, *order], ['-no-pie', '-Wl,--version-script=' + str(script)], reference, flavor, success=None)
                    result = (linked.returncode == 0, self.run_image(path).returncode if linked.returncode == 0 else None)
                    if reference: expected = result
                    else: self.assertEqual(result, expected, (flavor, [p.name for p in order]))
        weak_first = self.obj('weak-first-version', '.data\n.weak xa_1\nxa_1: .quad 1\n.symver xa_1, xa@@V1\n')
        strong_second = self.obj('strong-second-version', '.data\n.globl xa_2\nxa_2: .quad 2\n.symver xa_2, xa@@V2\n')
        for flavor in ['bald', 'ld.lld']:
            for reference in self.arms():
                for order in [[strong, strong_second], [strong_second, strong]]:
                    result, _ = self.link(flavor, order, ['-shared', '--version-script=' + str(script)], reference=reference)
                    self.assertNotEqual(result.returncode, 0)
            for order in [[weak_first, weak], [weak, weak_first]]:
                expected = None
                for reference in self.arms():
                    path = self.link_ok(flavor, order, ['-shared', '--version-script=' + str(script)], reference)
                    image = Elf(path)
                    facts = versioned_symbols(image)
                    if reference: expected = facts
                    else: self.assertEqual(facts, expected, (flavor, [p.name for p in order]))

        plain_main = self.cc('plain-version-main', 'extern long xa; int main(){return (int)xa;}')
        for flavor in ['bald', 'ld.lld']:
            for order in [[weak_first, weak], [weak, weak_first]]:
                expected = None
                for reference in self.arms():
                    path, _ = self.exe([plain_main, *order], ['-no-pie', '-Wl,--version-script=' + str(script)], reference, flavor)
                    result = self.run_image(path).returncode
                    if reference: expected = result
                    else: self.assertEqual(result, expected, (flavor, [p.name for p in order]))
        weak_again = self.obj('weak-again-version', '.data\n.weak xa_again\nxa_again: .quad 3\n.symver xa_again, xa@@V1\n')
        compatibility = self.obj('compatibility-version', '.data\n.globl xa_compat\nxa_compat: .quad 4\n.symver xa_compat, xa@V1\n')
        for order in [[strong, weak, weak_again], [strong, weak_again, weak], [weak_again, weak, strong], [strong, weak, compatibility], [compatibility, strong, weak]]:
            expected = None
            for reference in self.arms():
                path = self.link_ok('ld.lld', order, ['-shared', '--version-script=' + str(script)], reference)
                facts = versioned_symbols(Elf(path))
                if reference: expected = facts
                else: self.assertEqual(facts, expected, [p.name for p in order])

    def test_f1256_partial_never_backwards_extracts_in_gnu(self):
        main = self.obj('partial-demand', '.data\n.quad xa\n')
        definition = self.obj('partial-def', '.data\n.globl xa\nxa: .quad 0x111\n')
        archive = self.archive('partial', definition)
        for reference in self.arms():
            for flavor, defined in [('bald', False), ('ld.lld', True)]:
                path = self.link_ok(flavor, [archive, main], ['-r'], reference)
                self.assertEqual(Elf(path).symbols()['xa'][4] != 0, defined)

    def test_f1257_implicit_extern_does_not_promote_prior_weak(self):
        main = self.obj('extern-weak', '.globl _start\n_start: ret\n.weak xa\n.data\n.quad xa\n')
        definition = self.obj('extern-def', '.data\n.globl xa\nxa: .quad 0x111\n')
        archive = self.archive('extern', definition)
        script = self.root / 'extern.t'
        script.write_text('EXTERN(xa)\n')
        for reference in self.arms():
            path = self.link_ok('bald', [main, script, archive], reference=reference)
            symbol = Elf(path).symbols().get('xa')
            self.assertTrue(symbol is None or symbol[4] == 0)
            path = self.link_ok('bald', [main, archive], ['-u', 'xa'], reference)
            self.assertNotEqual(Elf(path).symbols()['xa'][4], 0)

        plain = self.entry()
        for reference in self.arms():
            path = self.link_ok('bald', [plain, archive, script], reference=reference)
            symbol = Elf(path).symbols().get('xa')
            self.assertTrue(symbol is None or symbol[4] == 0)
            result, _ = self.link('bald', [main, '--defsym=zz=xa', archive], reference=reference)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('xa', result.stderr.decode())

    def test_f1258_lazy_original_preserves_weak_wrapper_binding(self):
        main = self.obj('wrap-weak', '.globl _start\n_start: ret\n.weak xa\n.data\n.quad xa\n')
        original = self.obj('wrap-original', '.data\n.globl xa\nxa: .quad 0x111\n')
        wrapper = self.obj('wrap-body', '.data\n.globl __wrap_xa\n__wrap_xa: .quad 0x333\n')
        original = self.archive('original', original)
        wrapper = self.archive('wrapper', wrapper)
        for reference in self.arms():
            path = self.link_ok('ld.lld', [main, wrapper, original], ['--wrap=xa'], reference)
            symbol = Elf(path).symbols().get('__wrap_xa')
            self.assertTrue(symbol is None or symbol[4] == 0)

    def test_f1259_lld_fortran_common_accepts_function_provider(self):
        main = self.obj('fortran', '.globl _start\n_start: ret\n.comm xa,4,4\n')
        function = self.obj('function', '.text\n.globl xa\n.type xa,@function\nxa: ret\n')
        archive = self.archive('function', function)
        for reference in self.arms():
            path = self.link_ok('ld.lld', [main, archive], ['--fortran-common'], reference)
            self.assertEqual(Elf(path).symbols()['xa'][2], 2)
            path = self.link_ok('bald', [main, archive], reference=reference)
            self.assertEqual(Elf(path).symbols()['xa'][2], 1)

    def test_f1260_versioned_dso_need_extracts_exact_member(self):
        version = self.obj('version-provider', '.data\n.globl xa\nxa: .quad 1\n')
        script = self.root / 'v.map'
        script.write_text('V1 { global: xa; local: *; };\n')
        libv = self.link_ok('bald', [version], ['-shared', '--version-script=' + str(script), '-soname', 'libv.so'], True)
        shutil.copy2(libv, self.root / 'libv.so')
        use = self.obj('version-use', '.data\n.globl uref\nuref: .quad xa\n')
        libu = self.link_ok('bald', [use, self.root / 'libv.so'], ['-shared', '-soname', 'libu.so'], True)
        shutil.copy2(libu, self.root / 'libu.so')
        main = self.obj('version-main', '.globl _start\n_start: ret\n.data\n.quad uref\n')
        for suffix in ['@V1', '@@V1']:
            definition = self.obj('exact', '.data\n.globl xa_1\nxa_1: .quad 0x77\n.symver xa_1, xa' + suffix + '\n')
            archive = self.archive('exact', definition)
            for reference in self.arms():
                path = self.link_ok('bald', [main, self.root / 'libu.so', archive], ['-rpath-link=' + str(self.root)], reference)
                symbols = Elf(path).symbols(dynamic=True)
                self.assertTrue(any(name.startswith('xa') and symbol[4] != 0 for name, symbol in symbols.items()))

    def test_f1261_implicit_entry_does_not_extract(self):
        main = self.entry()
        definition = self.obj('entry-member', '.text\n.globl xe\nxe: ret\n.section .init_array,"aw"\n.quad 0x77\n')
        archive = self.archive('entry-member', definition)
        script = self.root / 'entry.t'
        script.write_text('ENTRY(xe)\n')
        for reference in self.arms():
            path = self.link_ok('bald', [main, script, archive], reference=reference)
            self.assertNotIn('xe', Elf(path).symbols())
            self.assertEqual(Elf(path).entry, Elf(path).symbols()['_start'][0])
            path = self.link_ok('bald', [main, archive], ['-e', 'xe'], reference)
            self.assertIn('xe', Elf(path).symbols())

    def test_f1263_gnu_diagnoses_later_dso_tls_type(self):
        data = self.provider('plain', 'int xv=2;')
        tls = self.provider('tls', '__thread int xv=1;')
        for thread in [False, True]:
            main = self.cc('tls-main', ('extern __thread int xv;' if thread else 'extern int xv;') + 'int main(){return xv;}')
            libraries = [tls, data] if thread else [data, tls]
            for reference in self.arms():
                _, result = self.exe([main, *libraries], ['-no-pie', '-Wl,--no-as-needed'], reference, success=False)
                self.assertIn('TLS', result.stderr.decode())
                self.exe([main, *libraries], ['-no-pie', '-Wl,--no-as-needed'], reference, 'ld.lld')

        for definition in ['int xv=3;', 'int xv;']:
            main = self.cc('tls-defined-main', definition + 'int main(){return xv;}', ['-fcommon'])
            for libraries, success in [([tls, data], True), ([data, tls], definition != 'int xv;')]:
                for reference in self.arms():
                    self.exe([main, *libraries], ['-no-pie', '-Wl,--no-as-needed'], reference, success=success)
        no_reference = self.entry()
        for reference in self.arms():
            self.link_ok('bald', [no_reference, data, tls], ['--as-needed'], reference)
            result, _ = self.link('bald', [no_reference, data, tls], ['--no-as-needed'], reference=reference)
            self.assertNotEqual(result.returncode, 0)

    def test_f1264_gnu_replays_dso_weak_common_order(self):
        lib = self.provider('order', 'int xa=7;')
        weak = self.cc('order-weak', '__attribute__((weak)) int xa=3;')
        common = self.cc('order-common', 'int xa;', ['-fcommon'])
        main = self.cc('order-main', 'extern int xa;int main(){return xa+42;}')
        for reference in self.arms():
            for inputs, expected in [([lib, weak, common], 42), ([lib, common, weak], 45), ([weak, lib, common], 42)]:
                path, _ = self.exe([main, *inputs], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference)
                self.assertEqual(self.run_image(path).returncode, expected)

        hidden = self.cc('order-hidden-weak', '__attribute__((weak,visibility("hidden"))) int xa=3;')
        for reference in self.arms():
            path, _ = self.exe([main, lib, common, hidden], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference)
            self.assertEqual(self.run_image(path).returncode, 45)

        # Compare the reported library-first/intermediate orders with hidden/COMMON siblings.
        import itertools
        for visibility in ['', ',visibility("hidden")']:
            weak_case = self.cc('order-matrix-weak', '__attribute__((weak' + visibility + ')) int xa=3;')
            for kind, source in [('data', 'int xa=7;'), ('bss', 'int xa[4];'), ('weak', '__attribute__((weak)) int xa=7;')]:
                library = self.provider('order-matrix-' + kind, source)
                for order in itertools.permutations([library, weak_case, common]):
                    if order[-1] == library:
                        continue
                    expected = None
                    for reference in self.arms():
                        path, result = self.exe([main, *order], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference, success=None)
                        facts = (result.returncode == 0, self.run_image(path).returncode if result.returncode == 0 else None, Elf(path).symbols()['xa'][1] if result.returncode == 0 else None)
                        if reference: expected = facts
                        else: self.assertEqual(facts, expected, (visibility, kind, [p.name for p in order]))

    def test_f1265_weak_and_bss_dso_do_not_block_common_upgrade(self):
        common = self.cc('upgrade-common', 'int xa;', ['-fcommon'])
        strong = self.cc('upgrade-strong', 'int xa=9; int upgrade_marker=17;')
        archive = self.archive('upgrade', strong)
        main = self.cc('upgrade-main', 'extern int xa;int main(){return xa+42;}')
        for source in ['__attribute__((weak)) int xa=7;', 'int xa[4];', 'int xa(void){return 7;}']:
            lib = self.provider('upgrade-dso', source)
            for reference in self.arms():
                for order in [[lib, common], [common, lib]]:
                    path, _ = self.exe([main, *order, archive], ['-no-pie', '-Wl,--no-as-needed,-rpath,' + str(self.root)], reference)
                    self.assertIn('upgrade_marker', Elf(path).symbols())
                    self.assertEqual(self.run_image(path).returncode, 51)

    def test_f1266_lld_common_growth_respects_weak_interposition(self):
        lib = self.provider('growth', 'long xa=1;')
        weak = self.cc('growth-weak', '__attribute__((weak)) long xa=2;')
        common = self.obj('growth-common', '.comm xa,4,4\n')
        main = self.entry()
        for reference in self.arms():
            for order in [[lib, weak, common], [weak, lib, common], [lib, common]]:
                path = self.link_ok('ld.lld', [main, *order], reference=reference)
                self.assertEqual(Elf(path).symbols()['xa'][1], 8 if len(order) == 2 else 4)

    def test_f1267_static_dynamic_list_does_not_root_gnu(self):
        main = self.entry()
        data = self.obj('gc-data', '.section .data.gc,"aw"\n.globl gc\ngc: .quad 1\n')
        script = self.root / 'list.map'
        script.write_text('{ gc; };\n')
        for reference in self.arms():
            for flavor, keep in [('bald', False), ('ld.lld', True)]:
                for flags in [['--export-dynamic-symbol=gc'], ['--dynamic-list=' + str(script)]]:
                    path = self.link_ok(flavor, [main, data], ['--gc-sections', *flags], reference)
                    self.assertEqual('gc' in Elf(path).symbols(), keep)


if __name__ == '__main__':
    unittest.main()
