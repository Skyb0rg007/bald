#!/usr/bin/env python3
"""Ten additional Mach-O regressions on d38112f66; no Apple SDK required.

Usage: test-macho-link-followup.py BALD [unittest options]
Uses real objects and the pinned reference LLD. Both architectures run each
applicable case, including multiple local unwind personalities with equal names.
"""
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = reference_lld('ld64.lld')
ARCHES = ('arm64', 'x86_64')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        self.symbols = {}
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', self.data, at)
            if cmd == 0x19:
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + 80 * i
                    sect = self.data[s:s + 16].rstrip(b'\0').decode()
                    seg = self.data[s + 16:s + 32].rstrip(b'\0').decode()
                    self.sections[seg, sect] = struct.unpack_from('<QQI', self.data, s + 32)
            elif cmd == 2:
                symoff, count, stroff = struct.unpack_from('<III', self.data, at + 8)
                for i in range(count):
                    name, kind, _, _, value = struct.unpack_from('<IBBHQ', self.data, symoff + 16 * i)
                    if not kind & 0xe0:
                        start = stroff + name
                        end = self.data.index(0, start)
                        self.symbols[self.data[start:end].decode()] = value
            at += size

    def read(self, address, fmt='<Q'):
        for start, size, offset in self.sections.values():
            if start <= address < start + size:
                return struct.unpack_from(fmt, self.data, offset + address - start)[0]
        raise AssertionError(f'unmapped address {address:#x}')


class Followup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-macho-followup-')
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.serial = 0

    def tool(self, *args, cache=False):
        return subprocess.run(list(map(str, args)), capture_output=True, text=True,
                              env=dict(os.environ, BALD_CACHE=str(self.directory / 'cache') if cache else '0'), timeout=90)

    def cc(self, arch, source):
        self.serial += 1
        path = self.directory / f'input-{self.serial}.s'
        path.write_text(source)
        obj = path.with_suffix('.o')
        result = self.tool('clang', '-target', arch + '-apple-macos11', '-c', path, '-o', obj)
        self.assertEqual(result.returncode, 0, result.stderr)
        return obj

    def link(self, arch, objects, flags=(), *, reference=False, success=True, cache=False):
        self.serial += 1
        path = self.directory / ('cached.dylib' if cache else f'image-{self.serial}.dylib')
        driver = [LLD] if reference else [BALD, '--no-fork', '--threads=1']
        result = self.tool(*driver, '-arch', arch, '-dylib', '-platform_version',
                           'macos', '11', '11', '-no_deduplicate', *(['--incremental'] if cache else []), *flags, *objects, '-o', path, cache=cache)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, 'unexpectedly accepted incompatible input')
        return path

    def stub(self, arch, name, contents, targets=None):
        path = self.directory / (name + '.tbd')
        path.write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {targets or arch + "-macos"} ]\n'
                        f'install-name: /{name}\n{contents}...\n')
        return path

    def main(self, arch):
        return self.cc(arch, '.text\n.globl _main\n_main:ret\n.subsections_via_symbols\n')

    def exports(self, path):
        result = self.tool('llvm-objdump', '--macho', '--exports-trie', path)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def run_carrier(self, image, entry, arch):
        # Execute the actual linked instructions and data under Linux/QEMU.
        # This checks load/address semantics, not the Darwin loader ABI.
        parsed = Image(image)
        segments = []
        at = 32
        for _ in range(struct.unpack_from('<I', parsed.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', parsed.data, at)
            if cmd == 0x19:
                addr, memsz, off, filesz = struct.unpack_from('<QQQQ', parsed.data, at + 24)
                prot = struct.unpack_from('<I', parsed.data, at + 60)[0]
                if filesz:
                    segments.append((addr, memsz, parsed.data[off:off + filesz], prot))
            at += size
        data = bytearray(4096)
        headers = []
        for addr, memsz, payload, prot in segments:
            while len(data) % 4096 != addr % 4096:
                data.append(0)
            off = len(data)
            headers.append(struct.pack('<IIQQQQQQ', 1, (4 if prot & 1 else 0) | (2 if prot & 2 else 0) | (1 if prot & 4 else 0),
                                       off, addr + 0x400000, addr + 0x400000, len(payload),
                                       memsz if prot & 2 else len(payload), 4096))
            data.extend(payload)
        data[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01'+bytes(9), 2,
                                183 if arch == 'arm64' else 62, 1, parsed.symbols[entry] + 0x400000,
                                64, 0, 0, 64, 56, len(headers), 64, 0, 0)
        for i, header in enumerate(headers):
            data[64+56*i:120+56*i] = header
        path = self.directory / 'carrier'
        path.write_bytes(data)
        path.chmod(0o755)
        native = sys.platform == 'linux' and platform.machine() in (
            ('aarch64', 'arm64') if arch == 'arm64' else ('x86_64', 'AMD64'))
        qemu = next((found for name in (
            ('qemu-aarch64-static', 'qemu-aarch64') if arch == 'arm64'
            else ('qemu-x86_64-static', 'qemu-x86_64')) if (found := shutil.which(name))), None)
        command = [] if native else [qemu] if qemu else [
            'uv', 'run', '--managed-python', '--script',
            str(Path(__file__).with_name('execute-elf-probe.py'))]
        result = self.tool(*command, path)
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_f238_reordered_atoms_keep_congruence_and_aligned_loads(self):
        for arch in ARCHES:
            code = ('movaps _vector(%rip),%xmm0\nmovd %xmm0,%eax\ncmp $1,%eax\njne 1f\nmov $42,%edi\njmp 2f\n1:mov $99,%edi\n2:mov $60,%eax\nsyscall\n' if arch == 'x86_64'
                    else 'adrp x0,_vector@PAGE\nadd x0,x0,_vector@PAGEOFF\nldr q0,[x0]\numov w1,v0.s[0]\ncmp w1,#1\nb.ne 1f\nmov x0,#42\nb 2f\n1:mov x0,#99\n2:mov x8,#93\nsvc #0\n')
            obj = self.cc(arch, '.text\n.globl _probe,_duplicate\n_probe:\n'+code+'_duplicate:\n'+code+
                          '.data\n.p2align 5\n.space 3\n.globl _odd\n_odd:.space 29\n'
                          '.globl _vector\n_vector:.quad 1,2\n.space 17\n.globl _tail\n_tail:.byte 7\n.subsections_via_symbols\n')
            order = self.directory / 'order'
            order.write_text('_tail\n_vector\n_odd\n_probe\n')
            partial = self.directory / 'partial.o'
            result = self.tool(BALD, '--no-fork', '-arch', arch, '-platform_version', 'macos', '11', '11', '-r', obj, '-o', partial)
            self.assertEqual(result.returncode, 0, result.stderr)
            for inputs in [[obj], [partial]]:
                for flags in [[], ['-order_file', order], ['-order_file', order, '-dead_strip'], ['-order_file', order, '--icf=all']]:
                    for reference in [True, False]:
                        path = self.link(arch, inputs, flags, reference=reference)
                        image = Image(path)
                        if '--icf=all' in flags:
                            self.assertEqual(image.symbols['_probe'], image.symbols['_duplicate'])
                        for name, residue in [('_odd', 3), ('_vector', 0), ('_tail', 1)]:
                            if not reference or name == '_vector':
                                self.assertEqual(image.symbols[name] % 32, residue, (arch, flags, name, reference))
                        self.run_carrier(path, '_probe', arch)
            for _ in range(2):
                path = self.link(arch, [obj], ['-order_file', order], cache=True)
                self.run_carrier(path, '_probe', arch)
            # Grow a neighboring atom, preserving the vector's original alignment.
            extra = self.cc(arch, '.data\n.globl _new\n_new:.space 73\n.subsections_via_symbols\n')
            warm = self.link(arch, [extra, obj], ['-order_file', order], cache=True)
            fresh = self.link(arch, [extra, obj], ['-order_file', order])
            for name in ['_odd', '_vector', '_tail']:
                self.assertEqual(Image(warm).symbols[name] % 32, Image(fresh).symbols[name] % 32)
            self.run_carrier(fresh, '_probe', arch)
            self.run_carrier(warm, '_probe', arch)

    def test_f241_directives_at_version_endpoints_and_library_ordinals(self):
        for arch in ARCHES:
            caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad _value\n')
            directives = [
                '$ld$install_name$os11.0$/renamed',
                '$ld$previous$/prior$2.0$1$11.0$12.0$_value$',
                '$ld$previous$/prior$2.0$1$11.0$12.0$$',
            ]
            for directive in directives:
                stub = self.stub(arch, 'directives', f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _value, "{directive}" ]\n')
                for version in ['10.15', '11.0', '11.1', '12.0']:
                    decoded = []
                    for reference in [True, False]:
                        path = self.link(arch, [caller, stub], ['-no_fixup_chains', '-platform_version', 'macos', version, version], reference=reference)
                        # llvm-objdump decodes both ordinal-bearing bindings and load commands.
                        loads = self.tool('llvm-objdump', '--macho', '--dylibs-used', path)
                        binds = self.tool('llvm-objdump', '--macho', '--bind', path)
                        self.assertEqual(loads.returncode, 0, loads.stderr)
                        self.assertEqual(binds.returncode, 0, binds.stderr)
                        libraries = [l.strip().split(' (compatibility')[0] for l in loads.stdout.splitlines()[1:] if 'image-' not in l]
                        binding = [line.split()[-2:] for line in binds.stdout.splitlines() if line.rstrip().endswith('_value')]
                        decoded.append((libraries, binding))
                    self.assertEqual(*decoded, (arch, directive, version))

    def test_previous_provider_fulfils_only_referenced_explicit_linkage(self):
        for arch in ARCHES:
            stub = self.stub(arch, 'original',
                f'exports:\n  - targets: [ {arch}-macos ]\n'
                '    symbols: [ _value, _other, "$ld$previous$/prior$2.0$1$11.0$12.0$_value$" ]\n')
            for redirected in [False, True]:
                for ordinary in [False, True]:
                    caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad '
                                     + ('_value' if redirected else '0') + '\n.quad '
                                     + ('_other' if ordinary else '0') + '\n')
                    for needed in [False, True]:
                        for dead_strip in [False, True]:
                            flags = (['-needed_library', stub] if needed else [])
                            flags += ['-dead_strip'] if dead_strip else []
                            expected = (['/original'] if not redirected or ordinary or needed else [])
                            expected += ['/prior'] if redirected else []
                            for reference in [True, False]:
                                with self.subTest(arch=arch, redirected=redirected, ordinary=ordinary,
                                                  needed=needed, dead_strip=dead_strip, reference=reference):
                                    path = self.link(arch, [caller, stub], flags, reference=reference)
                                    loads = self.tool('llvm-objdump', '--macho', '--dylibs-used', path)
                                    self.assertEqual(loads.returncode, 0, loads.stderr)
                                    actual = [line.strip().split(' (compatibility')[0]
                                              for line in loads.stdout.splitlines()[1:] if 'image-' not in line]
                                    self.assertEqual(actual, expected)

    def test_previous_provider_identity_survives_shared_install_names(self):
        for arch in ARCHES:
            original = self.stub(arch, 'original',
                f'exports:\n  - targets: [ {arch}-macos ]\n'
                '    symbols: [ _value, "$ld$previous$/prior$2.0$1$11.0$12.0$_value$" ]\n')
            prior = self.stub(arch, 'prior',
                f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _value, _other ]\n')
            for symbol in ['_value', '_other']:
                caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad '+symbol+'\n')
                for earlier in [False, True]:
                    inputs = [original, prior] if earlier else [prior, original]
                    expected = ['/original', '/prior'] if earlier else ['/prior', '/original']
                    if earlier and symbol == '_value':
                        expected = ['/prior']
                    for reference in [True, False]:
                        with self.subTest(arch=arch, symbol=symbol, earlier=earlier, reference=reference):
                            path = self.link(arch, [caller, *inputs], reference=reference)
                            loads = self.tool('llvm-objdump', '--macho', '--dylibs-used', path)
                            self.assertEqual(loads.returncode, 0, loads.stderr)
                            actual = [line.strip().split(' (compatibility')[0]
                                      for line in loads.stdout.splitlines()[1:] if 'image-' not in line]
                            self.assertEqual(actual, expected)

    def test_f241_hide_add_weak_and_malformed_directives(self):
        for arch in ARCHES:
            caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad _value\n')
            for directive, ordinary in [('$ld$hide$os11.0$_value', True),
                                        ('$ld$add$os11.0$_value', False),
                                        ('$ld$hide$osnotaversion$_value', True),
                                        ('$ld$previous$/old$x$1$11$12$_value$', True)]:
                names = ('_value, ' if ordinary else '') + '"'+directive+'"'
                stub = self.stub(arch, 'forms', f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {names} ]\n')
                for version in ['10.15', '11.0', '12.0']:
                    statuses = []
                    for driver in [[LLD], [BALD, '--no-fork']]:
                        result = self.tool(*driver, '-arch', arch, '-dylib', '-platform_version', 'macos', version, version,
                                           caller, stub, '-o', self.directory/'forms.dylib')
                        statuses.append(result.returncode == 0)
                    if directive.startswith('$ld$add$') and version == '11.0':
                        # Pinned LLD ignores add; Bald implements the ld64 directive.
                        self.assertEqual(statuses, [False, True])
                    else:
                        self.assertEqual(*statuses, (arch, directive, version))
            for weak in [False, True]:
                directive = '$ld$previous$/prior$2$1$11$12$_value$'
                body = f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ "{directive}"'+(' ]\n    weak-symbols: [ _value' if weak else ', _value')+' ]\n'
                stub = self.stub(arch, 'weak-previous', body)
                results = []
                for reference in [True, False]:
                    path = self.link(arch, [caller, stub], ['-no_fixup_chains'], reference=reference)
                    binds = self.tool('llvm-objdump', '--macho', '--bind', path)
                    results.append([' '.join(line.split()[3:]) for line in binds.stdout.splitlines() if '_value' in line])
                self.assertEqual(*results, (arch, weak))

    def test_f241_inlined_directives_preserve_umbrella_ownership(self):
        for arch in ARCHES:
            caller = self.cc(arch, '.data\n.globl _pointer\n_pointer:.quad _value,_own\n')
            for directive in ['$ld$install_name$os11$/changed-sub',
                              '$ld$previous$/prior$2$1$11$12$_value$']:
                parent = self.stub(arch, 'umbrella', f'reexported-libraries:\n  - targets: [ {arch}-macos ]\n'
                                   '    libraries: [ /private/sub ]\nexports:\n'
                                   f'  - targets: [ {arch}-macos ]\n    symbols: [ _own ]\n')
                parent.write_text(parent.read_text().removesuffix('...\n')+
                                  f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /private/sub\n'
                                  f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ "{directive}" ]\n'
                                  '    weak-symbols: [ _value ]\n...\n')
                for version in ['10.15', '11.0', '12.0']:
                    results = []
                    for reference in [True, False]:
                        path = self.link(arch, [caller, parent], ['-no_fixup_chains', '-platform_version', 'macos', version, version], reference=reference)
                        binds = self.tool('llvm-objdump', '--macho', '--bind', path)
                        results.append(sorted([line.split()[-2:] for line in binds.stdout.splitlines()
                                        if line.rstrip().endswith(('_value', '_own'))]))
                    self.assertEqual(*results, (arch, directive, version))

    def test_wildcard_reexports_include_unreferenced_dependency_exports(self):
        for arch in ARCHES:
            obj = self.main(arch)
            provider = self.cc(arch, '.data\n.globl _foo, _bar\n_foo:.quad 1\n_bar:.quad 2\n')
            binary = self.link(arch, [provider], ['-install_name', '/provider'], reference=True)
            stub = self.stub(arch, 'provider', f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo, _bar ]\n')
            for dependency in [binary, stub]:
                for reference in [True, False]:
                    path = self.link(arch, [obj, dependency], ['-exported_symbol', '_f*', '-dead_strip_dylibs'], reference=reference)
                    exports = self.exports(path)
                    self.assertIn('[re-export] _foo', exports)
                    self.assertNotIn('_bar', exports)
                common = self.cc(arch, '.comm _foo,8,3\n')
                for reference in [True, False]:
                    path = self.link(arch, [obj, common, dependency], ['-exported_symbol', '_f*'], reference=reference)
                    self.assertNotIn('[re-export] _foo', self.exports(path))
                    self.assertIn('_foo', Image(path).symbols)

    def test_own_strong_export_beats_private_reexported_weak_copy(self):
        for arch in ARCHES:
            ptr = self.cc(arch, '.data\n.globl _ptr\n_ptr:.quad _foo\n')
            parent = self.stub(arch, 'A', f'reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ /private/B ]\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\n')
            parent.write_text(parent.read_text().replace('...\n', '') +
                              f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /private/B\nexports:\n  - targets: [ {arch}-macos ]\n    weak-symbols: [ _foo ]\n...\n')
            later = self.stub(arch, 'C', f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\n')
            for reference in [True, False]:
                path = self.link(arch, [ptr, parent, later], reference=reference)
                nm = self.tool('llvm-nm', '-m', path).stdout
                self.assertIn('_foo (from /A)', nm)
            # Add a new import through the same cached invocation. Provider
            # discovery during a patch must agree with full-link precedence.
            source = ptr.with_suffix('.s')
            source.write_text('.data\n.globl _ptr\n_ptr:.quad 0\n')
            self.assertEqual(self.tool('clang', '-target', arch + '-apple-macos11', '-c', source, '-o', ptr).returncode, 0)
            self.link(arch, [ptr, parent, later], cache=True)
            source.write_text('.data\n.globl _ptr\n_ptr:.quad _foo\n')
            self.assertEqual(self.tool('clang', '-target', arch + '-apple-macos11', '-c', source, '-o', ptr).returncode, 0)
            path = self.link(arch, [ptr, parent, later], cache=True)
            self.assertIn('_foo (from /A)', self.tool('llvm-nm', '-m', path).stdout)

    def test_tbd_entry_targets_apply_regardless_of_key_order(self):
        for arch, other in [('arm64', 'x86_64'), ('x86_64', 'arm64')]:
            ptr = self.cc(arch, '.data\n.globl _ptr\n_ptr:.quad _foo\n')
            stub = self.stub(arch, 'order', f'exports:\n  - symbols: [ _foo ]\n    targets: [ {other}-macos ]\n', targets=f'{arch}-macos, {other}-macos')
            for reference in [True, False]:
                self.link(arch, [ptr, stub], reference=reference, success=False)
            stub.write_text(stub.read_text().replace(f'targets: [ {other}-macos ]', f'targets: [ {arch}-macos ]'))
            self.link(arch, [ptr, stub])

    def test_tbd_platform_filters_same_cpu_exports(self):
        for arch in ARCHES:
            ptr = self.cc(arch, '.data\n.globl _ptr\n_ptr:.quad _foo\n')
            stub = self.stub(arch, 'platform', f'exports:\n  - targets: [ {arch}-ios ]\n    symbols: [ _foo ]\n', targets=f'{arch}-ios')
            for reference in [True, False]:
                self.link(arch, [ptr, stub], reference=reference, success=False)
            # LLD 23 checks document compatibility but collapses per-symbol
            # platforms for a CPU shared by multiple targets. Check the TAPI
            # target semantics directly in this case.
            stub.write_text(stub.read_text().replace(f'targets: [ {arch}-ios ]', f'targets: [ {arch}-macos, {arch}-ios ]', 1))
            self.link(arch, [ptr, stub], success=False)
            # The JSON spelling must apply the same target rule.
            stub.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': {
                'target_info': [{'target': arch + '-macos'}, {'target': arch + '-ios'}],
                'install_names': [{'name': '/platform'}],
                'exported_symbols': [{'targets': [arch + '-ios'], 'data': {'global': ['_foo']}}]}}))
            self.link(arch, [ptr, stub], success=False)
            source = ptr.with_suffix('.s')
            source.write_text('.data\n.globl _ptr\n_ptr:.quad 0\n')
            self.assertEqual(self.tool('clang', '-target', arch + '-apple-macos11', '-c', source, '-o', ptr).returncode, 0)
            self.link(arch, [ptr, stub], cache=True)
            source.write_text('.data\n.globl _ptr\n_ptr:.quad _foo\n')
            self.assertEqual(self.tool('clang', '-target', arch + '-apple-macos11', '-c', source, '-o', ptr).returncode, 0)
            self.link(arch, [ptr, stub], cache=True, success=False)

    def test_objc_selector_stubs_can_call_local_dispatcher(self):
        for arch in ARCHES:
            call = 'bl "_objc_msgSend$test"' if arch == 'arm64' else 'callq "_objc_msgSend$test"'
            obj = self.cc(arch, f'.text\n.globl _objc_msgSend, _func\n_objc_msgSend:ret\n_func:{call}\nret\n.subsections_via_symbols\n')
            for flags in [[], ['-dead_strip', '-exported_symbol', '_func']]:
                for reference in [True, False]:
                    path = self.link(arch, [obj], flags, reference=reference)
                    image = Image(path)
                    got = image.sections['__DATA_CONST', '__got'][0]
                    self.assertEqual(image.read(got), image.symbols['_objc_msgSend'])
                    self.assertGreater(image.symbols['_objc_msgSend'], 0)
                    self.assertIn(('__TEXT', '__objc_stubs'), image.sections)

    def test_local_symbol_name_does_not_reach_another_objects_global(self):
        for arch in ARCHES:
            local = self.cc(arch, '.data\n.globl _entry\n_entry:.quad _same\n_same:.quad 123\n.subsections_via_symbols\n')
            global_ = self.cc(arch, '.data\n.globl _same\n_same:.quad _missing\n.subsections_via_symbols\n')
            for reference in [True, False]:
                image = Image(self.link(arch, [local, global_], ['-dead_strip', '-exported_symbol', '_entry'], reference=reference))
                self.assertEqual(image.read(image.read(image.symbols['_entry'])), 123)

    def test_private_common_can_be_dead_stripped_from_a_dylib(self):
        for arch in ARCHES:
            obj = self.cc(arch, '.text\n.globl _f\n_f:ret\n.private_extern _hidden\n.comm _hidden,4096,4\n')
            for reference in [True, False]:
                image = Image(self.link(arch, [obj], ['-dead_strip'], reference=reference))
                self.assertNotIn('_hidden', image.symbols)
                self.assertNotIn(('__DATA', '__common'), image.sections)
            image = Image(self.link(arch, [obj], ['-dead_strip', '-u', '_hidden']))
            self.assertIn('_hidden', image.symbols)

    def test_explicit_macho_target_allows_dylib_only_inputs(self):
        for arch in ARCHES:
            provider = self.cc(arch, '.data\n.globl _foo\n_foo:.quad 1\n')
            binary = self.link(arch, [provider], ['-install_name', '/provider'], reference=True)
            stub = self.stub(arch, 'provider', f'exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _foo ]\n')
            for dependency in [binary, stub]:
                for reference in [True, False]:
                    path = self.link(arch, [dependency], ['-u', '_foo'], reference=reference)
                    self.assertIn('_foo (from /provider)', self.tool('llvm-nm', '-m', path).stdout)
                self.link(arch, [dependency], ['-u', '_foo'], cache=True)
                cached = self.link(arch, [dependency], ['-u', '_foo'], cache=True)
                self.assertIn('_foo (from /provider)', self.tool('llvm-nm', '-m', cached).stdout)

    def test_local_personalities_keep_their_object_identity(self):
        for arch in ARCHES:
            objects = []
            for name in ['_f', '_g']:
                objects.append(self.cc(arch, f'.text\n.globl {name}\n{name}:\n.cfi_startproc\n.cfi_personality 155, _personality\nret\n.cfi_endproc\n_personality:ret\n.subsections_via_symbols\n'))
            for reference in [True, False]:
                path = self.link(arch, objects, ['-dead_strip', '-exported_symbol', '_f', '-exported_symbol', '_g'], reference=reference)
                image = Image(path)
                got, size, _ = image.sections['__DATA_CONST', '__got']
                self.assertEqual(size, 16)
                first, second = image.read(got), image.read(got + 8)
                self.assertGreater(first, 0)
                self.assertGreater(second, 0)
                self.assertNotEqual(first, second)
                # Each compact-unwind personality array entry names its own slot.
                unwind = image.sections['__TEXT', '__unwind_info'][0]
                offset = image.read(unwind + 12, '<I')
                count = image.read(unwind + 16, '<I')
                if arch == 'arm64' or count:
                    self.assertEqual(count, 2)
                    self.assertEqual({image.read(unwind + offset + i * 4, '<I') for i in range(count)}, {got, got + 8})
                else:
                    # x86 CFI personalities may stay encoded in __eh_frame;
                    # their GOT pointers above must still remain distinct.
                    self.assertIn(('__TEXT', '__eh_frame'), image.sections)
            flags = ['-dead_strip', '-exported_symbol', '_f', '-exported_symbol', '_g']
            self.link(arch, objects, flags, cache=True)
            source = objects[0].with_suffix('.s')
            source.write_text(source.read_text().replace('ret\n.cfi_endproc', 'nop\nnop\nret\n.cfi_endproc'))
            self.assertEqual(self.tool('clang', '-target', arch + '-apple-macos11', '-c', source, '-o', objects[0]).returncode, 0)
            image = Image(self.link(arch, objects, flags, cache=True))
            got = image.sections['__DATA_CONST', '__got'][0]
            slots = [image.read(got), image.read(got + 8)]
            self.assertNotEqual(*slots)
            for address in slots:
                self.assertEqual(image.read(address, '<I' if arch == 'arm64' else '<B'), 0xd65f03c0 if arch == 'arm64' else 0xc3)

    def test_order_file_keeps_first_occurrence_of_repeated_symbol(self):
        for arch in ARCHES:
            obj = self.cc(arch, '.text\n.globl _a, _b\n_a:ret\n_b:ret\n.subsections_via_symbols\n')
            order = self.directory / 'order.txt'
            order.write_text('_a\n_b\n_a\n')
            for reference in [True, False]:
                image = Image(self.link(arch, [obj], ['-order_file', order], reference=reference))
                self.assertLess(image.symbols['_a'], image.symbols['_b'])


if __name__ == '__main__':
    unittest.main()
