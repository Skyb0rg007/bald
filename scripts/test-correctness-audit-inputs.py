#!/usr/bin/env python3
"""F418–F423, F437–F439 and withdrawn F424: pinned LLVM input contracts.

BALD_TEST_FORMAT=macho|wasm selects standalone coverage. ELF/PE select no tests.
BALD_AUDIT_REFERENCE_ONLY=1 validates fixtures against installed LLVM references.
"""
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from reference_lld import reference_lld

REFERENCE_ONLY = os.environ.get('BALD_AUDIT_REFERENCE_ONLY') == '1'
TEST_FORMAT = os.environ.get('BALD_TEST_FORMAT')


def uint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def read_uint(data, at):
    value, shift = 0, 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
        shift += 7


def name(value):
    value = value.encode()
    return uint(len(value)) + value


def section(kind, body):
    return bytes([kind]) + uint(len(body)) + body


def wasm_sections(data):
    at = 8
    while at < len(data):
        kind = data[at]
        length, start = read_uint(data, at + 1)
        yield kind, data[start:start + length]
        at = start + length


def replace_custom(data, key, replacement):
    out = bytearray(data[:8])
    found = False
    for kind, body in wasm_sections(data):
        size, start = read_uint(body, 0) if kind == 0 else (0, 0)
        if kind == 0 and body[start:start + size] == key.encode():
            body = name(key) + replacement(body[start + size:])
            found = True
        out.extend(section(kind, body))
    assert found, key
    return bytes(out)


class Inputs(Audit):
    def link(self, flavor, objects, flags=(), **kwargs):
        if REFERENCE_ONLY:
            kwargs['reference'] = True
            flags = [flag for flag in flags if flag != '--incremental']
        return super().link(flavor, objects, flags, **kwargs)

    def flags(self, arch='arm64', version='11'):
        return ['-arch', arch, '-dylib', '-platform_version', 'macos', version, version,
                '-install_name', '/audit', '-no_uuid']

    def stub(self, filename, install, symbols=(), weak=(), targets=('arm64-macos',), extra=''):
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        text = ('--- !tapi-tbd\ntbd-version: 4\ntargets: [ ' + ', '.join(targets) +
                ' ]\ninstall-name: ' + install + '\n' + extra)
        if symbols or weak:
            text += 'exports:\n  - targets: [ ' + ', '.join(targets) + ' ]\n'
            if symbols:
                text += '    symbols: [ ' + ', '.join(symbols) + ' ]\n'
            if weak:
                text += '    weak-symbols: [ ' + ', '.join(weak) + ' ]\n'
        path.write_text(text + '...\n')
        return path

    def expect_reference(self, flavor, objects, flags=(), success=True):
        result, output = self.link(flavor, objects, flags, output='reference', reference=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode(errors='replace'))
        return output

    def dependencies(self, path):
        out = []
        for command, body in macho(path)['commands']:
            if command in {0xc, 0x80000018, 0x8000001f}:
                at = struct.unpack_from('<I', body, 8)[0]
                out.append(body[at:].split(b'\0', 1)[0].decode())
        return out

    def test_macho_F418_weak_dylib_keeps_archive_searching(self):
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'arm64-apple-macos11')
        member = self.obj('member', '.text\n.globl _foo\n_foo: ret\n', 'arm64-apple-macos11')
        archive = self.root / 'liba.a'
        self.checked(['llvm-ar', 'rcs', archive, member])
        stub = self.stub('weak.tbd', '/weak', weak=['_foo'])
        for strong in [False, True, False]:
            self.stub('weak.tbd', '/weak', symbols=['_foo'] if strong else (), weak=() if strong else ['_foo'])
            reference = self.expect_reference('ld64.lld', [obj, stub, archive], self.flags())
            self.assertEqual(macho(reference)['symbols']['_foo'][0] & 0xe == 0xe, not strong)
            output, _ = self.compare('ld64.lld', [obj, stub, archive], self.flags())
            self.assertEqual(macho(output)['symbols']['_foo'][0] & 0xe == 0xe, not strong)

    def test_macho_F419_imported_weak_definitions_bind_in_both_formats(self):
        source = ('.text\n.globl _root\n_root: adrp x0,_foo@GOTPAGE\n'
                  'ldr x0,[x0,_foo@GOTPAGEOFF]\nret\n.data\n.globl _pointer\n_pointer: .quad _foo\n')
        obj = self.obj('main', source, 'arm64-apple-macos11')
        provider = self.stub('weak.tbd', '/weak', weak=['_foo'])
        for version in ['11', '13']:
            flags = self.flags(version=version)
            for step, weak in enumerate([True, True, False, True]):
                # The first edit adds a direct weak pointer while its GOT slot
                # already exists, exercising retained weak-stream refresh.
                obj = self.obj('main', source if step else source.split('.data')[0], 'arm64-apple-macos11')
                self.stub('weak.tbd', '/weak', weak=['_foo'] if weak else (), symbols=() if weak else ['_foo'])
                reference = self.expect_reference('ld64.lld', [obj, provider], flags)
                output, _ = self.compare('ld64.lld', [obj, provider], flags)
                for image in [reference, output]:
                    self.assertEqual(bool(struct.unpack_from('<I', image.read_bytes(), 24)[0] & 0x10000), weak)
                    if version == '11':
                        commands = macho(image)['commands']
                        dyld = next(body for command, body in commands if command == 0x80000022)
                        self.assertEqual(struct.unpack_from('<I', dyld, 12)[0], 0, 'imported weak pointers must not rebase')
                        dump = self.checked(['llvm-objdump', '--macho', '--weak-bind', image]).decode()
                        self.assertEqual('_foo' in dump, weak)
                    else:
                        dump = self.checked(['llvm-objdump', '--macho', '--chained-fixups', image]).decode()
                        self.assertEqual('lib_ordinal = -3' in dump, weak)

    def test_macho_F419_bundle_loader_weak_definitions_bind_and_refresh(self):
        got = '.text\n.globl _root\n_root: adrp x0,_foo@GOTPAGE\nldr x0,[x0,_foo@GOTPAGEOFF]\nret\n'
        for version in ['11', '13']:
            flags = ['-arch', 'arm64', '-bundle', '-platform_version', 'macos', version, version,
                     '-no_uuid', '-bundle_loader', str(self.root/'loader')]
            for direct, weak in [(False, True), (True, True), (True, False), (True, True)]:
                provider = self.obj('loader', '.text\n.globl _main\n_main: ret\n.globl _foo\n'+
                                    ('.weak_definition _foo\n' if weak else '')+'_foo: ret\n', 'arm64-apple-macos11')
                result, _ = self.link('ld64.lld', [provider], ['-arch', 'arm64', '-platform_version', 'macos', version, version, '-export_dynamic', '-no_uuid'], output='loader', reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                obj = self.obj('bundle', got+('.data\n.globl _pointer\n_pointer: .quad _foo\n' if direct else ''), 'arm64-apple-macos11')
                reference = self.expect_reference('ld64.lld', [obj], flags)
                output, _ = self.compare('ld64.lld', [obj], flags)
                for image in [reference, output]:
                    self.assertEqual(bool(struct.unpack_from('<I', image.read_bytes(), 24)[0] & 0x10000), weak)
                    if version == '11':
                        dump = self.checked(['llvm-objdump', '--macho', '--weak-bind', image]).decode()
                        self.assertEqual('_foo' in dump, weak)
                    else:
                        dump = self.checked(['llvm-objdump', '--macho', '--chained-fixups', image]).decode()
                        self.assertEqual('lib_ordinal = -3' in dump, weak)

    def test_macho_F420_multiple_roots_and_final_slash(self):
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'arm64-apple-macos11')
        self.stub('r1/usr/lib/libSystem.tbd', '/usr/lib/libSystem.B.dylib')
        self.stub('r2/usr/lib/libfoo.tbd', '/first', ['_foo'])
        flags = [*self.flags(), '-syslibroot', str(self.root/'r1'), '-syslibroot', str(self.root/'r2'), '-lSystem', '-lfoo']
        self.expect_reference('ld64.lld', [obj], flags)
        self.compare('ld64.lld', [obj], flags)
        for option, folder in [('-L', '/usr/lib'), ('-F', '/Library/Frameworks')]:
            if option == '-F':
                self.stub('r1/Library/Frameworks/Q.framework/Q.tbd', '/Q', ['_foo'])
                selected = ['-framework', 'Q']
            else:
                selected = ['-lfoo']
            explicit = [*self.flags(), '-Z', '-syslibroot', str(self.root/'r1'), '-syslibroot', str(self.root/'r2'), option+folder, *selected]
            self.expect_reference('ld64.lld', [obj], explicit)
            self.compare('ld64.lld', [obj], explicit)
        self.stub('r1/usr/lib/libfoo.tbd', '/earlier', ['_foo'])
        output, _ = self.compare('ld64.lld', [obj], flags)
        self.assertIn('/earlier', self.dependencies(output))
        # Final '/' suppresses all roots, while -L still supplies the fixture.
        local = [*flags, '-syslibroot', '/', '-Z', '-L'+str(self.root/'r2/usr/lib')]
        self.expect_reference('ld64.lld', [obj], local, success=False)
        self.compare('ld64.lld', [obj], local, success=False)
        local += ['-L'+str(self.root/'r1/usr/lib')]
        self.expect_reference('ld64.lld', [obj], local)
        self.compare('ld64.lld', [obj], local)

    def test_macho_F421_abi_compatible_stub_subtypes(self):
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'x86_64-apple-macos11')
        for properties in [False, True]:
            for document_targets in [('x86_64h-macos',), ('x86_64-macos', 'x86_64h-macos')]:
                stub = self.stub('h.tbd', '/haswell', ['_foo'], targets=document_targets)
                text = stub.read_text().replace('exports:\n  - targets: [ '+', '.join(document_targets)+' ]', 'exports:\n  - targets: [ x86_64h-macos ]')
                if properties:
                    text = text.replace('install-name: /haswell', 'install-name: &name /haswell')
                stub.write_text(text)
                self.expect_reference('ld64.lld', [obj, stub], self.flags('x86_64'))
                self.compare('ld64.lld', [obj, stub], self.flags('x86_64'))

    def test_macho_F422_obsolete_options_warn_and_consume_operands(self):
        obj = self.obj('main', '.text\n.globl _root\n_root: ret\n', 'arm64-apple-macos11')
        zero = ('single_module multi_module prebind noprebind prebind_allow_overlap '
                'prebind_all_twolevel_modules noprebind_all_twolevel_modules nofixprebinding '
                'seglinkedit noseglinkedit sectorder_detail run_init_lazily nomultidefs '
                'twolevel_namespace_hints whatsloaded no_compact_linkedit allow_heap_execute '
                'no_zero_fill_sections warn_stabs warn_commons no_order_inits no_order_data '
                'dylinker bitcode_hide_symbols bitcode_verify').split()
        one = 'bitcode_symbol_map bitcode_process_mode segs_read_only_addr segs_read_write_addr seg_addr_table_filename'.split()
        for option, operand in [(option, []) for option in zero] + [(option, ['ignored']) for option in one]:
            with self.subTest(option=option):
                flags = [*self.flags(), '-'+option, *operand]
                self.expect_reference('ld64.lld', [obj], flags)
                _, log = self.compare('ld64.lld', [obj], flags)
                if not REFERENCE_ONLY:
                    self.assertIn('obsolete', log)
        for option in one:
            binary = reference_lld('ld64.lld') if REFERENCE_ONLY else self.root/'ld64.lld'
            result = self.tool([binary, *self.flags(), obj, '-o', self.root/'missing', '-'+option])
            self.assertNotEqual(result.returncode, 0, option)

    def test_macho_F422_pinned_warning_options_keep_their_arity(self):
        obj = self.obj('main', '.text\n.globl _root\n_root: ret\n', 'arm64-apple-macos11')
        records = json.loads((Path(__file__).parent/'fixtures/macho-ignored-options.json').read_text())
        for record in records:
            option, count = record['option'], record['arity']
            args = [option+'ignored'] if record['joined'] else [option, *(['ignored']*count)]
            with self.subTest(option=option):
                flags = [*self.flags(), *args]
                self.expect_reference('ld64.lld', [obj], flags)
                if option.startswith('-upward') and not REFERENCE_ONLY:
                    # Bald implements upward loads; the pinned reference ignores
                    # these options. A missing provider must reach input lookup.
                    result, _ = self.link('ld64.lld', [obj], flags)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b'ignored', result.stderr)
                    self.assertRegex(result.stderr, b'not found|No such file')
                    continue
                image, log = self.compare('ld64.lld', [obj], flags)
                if not REFERENCE_ONLY:
                    if option in ['-add_source_version', '-no_source_version']:
                        commands = {command for command, _ in macho(image)['commands']}
                        self.assertEqual(0x2a in commands, option == '-add_source_version')
                    elif option == '-version_load_command':
                        # Bald implements the command switch; the pinned LLD
                        # warning does not describe Bald's static-output policy.
                        static = ['-arch', 'arm64', '-static', '-e', '_root',
                                  '-platform_version', 'macos', '11', '11', '-no_uuid']
                        for extra in [[], [option]]:
                            output, _ = self.compare('ld64.lld', [obj], [*static, *extra])
                            commands = {command for command, _ in macho(output)['commands']}
                            self.assertEqual(0x32 in commands, bool(extra))
                    else:
                        self.assertIn('ignored by bald', log)
                for present in range(count):
                    binary = reference_lld('ld64.lld') if REFERENCE_ONLY else self.root/'ld64.lld'
                    result = self.tool([binary, *self.flags(), obj, '-o', self.root/'missing', option, *(['ignored']*present)])
                    self.assertNotEqual(result.returncode, 0)
        # -preload is otherwise ignored, but still forces classic fixups.
        flags = [*self.flags(version='13'), '-preload']
        reference = self.expect_reference('ld64.lld', [obj], flags)
        output, _ = self.compare('ld64.lld', [obj], flags)
        for image in [reference, output]:
            self.assertTrue(any(command == 0x80000022 for command, _ in macho(image)['commands']))
            self.assertFalse(any(command == 0x80000034 for command, _ in macho(image)['commands']))
        for invalid in [['-preload', '-fixup_chains'], ['-seg_addr_table', 'ignored'], ['-allow_stack_execute=1']]:
            self.expect_reference('ld64.lld', [obj], [*self.flags(), *invalid], success=False)
            self.compare('ld64.lld', [obj], [*self.flags(), *invalid], success=False)

    def test_macho_F423_default_framework_order(self):
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'arm64-apple-macos11')
        first = self.stub('sdk/Library/Frameworks/Q.framework/Q.tbd', '/Library/Frameworks/Q.framework/Q', ['_foo'])
        self.stub('sdk/System/Library/Frameworks/Q.framework/Q.tbd', '/System/Library/Frameworks/Q.framework/Q', ['_foo'])
        flags = [*self.flags(), '-syslibroot', str(self.root/'sdk'), '-framework', 'Q']
        for present in [True, False, True]:
            if present:
                self.stub(str(first.relative_to(self.root)), '/Library/Frameworks/Q.framework/Q', ['_foo'])
            else:
                first.unlink()
            reference = self.expect_reference('ld64.lld', [obj], flags)
            output, _ = self.compare('ld64.lld', [obj], flags)
            expected = '/Library/' if present else '/System/Library/'
            for image in [reference, output]:
                self.assertTrue(any(path.startswith(expected) for path in self.dependencies(image)))

    def test_macho_withdrawn_F424_keeps_pinned_output_client_policy(self):
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'arm64-apple-macos11')
        # Pinned LLD 23 derives the client from the output basename. F424 was
        # withdrawn after LLD 18 (which lacked these checks) proved misleading.
        for representation in ['yaml3', 'yaml4', 'properties', 'json', 'binary']:
            if representation == 'yaml3':
                text = '--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /restricted\nparent-umbrella: System\nexports:\n  - archs: [ arm64 ]\n    allowable-clients: [ Foo ]\n    symbols: [ _foo ]\n...\n'
            elif representation == 'json':
                text = json.dumps({'tapi_tbd_version': 5, 'main_library': {'target_info': [{'target': 'arm64-macos'}], 'install_names': [{'name': '/restricted'}], 'parent_umbrellas': [{'targets': ['arm64-macos'], 'umbrella': 'System'}], 'allowable_clients': [{'clients': ['Foo']}], 'exported_symbols': [{'data': {'global': ['_foo']}}]}})
            else:
                text = self.stub('restricted.tbd', '/restricted', ['_foo'], extra='parent-umbrella:\n  - targets: [ arm64-macos ]\n    umbrella: System\nallowable-clients:\n  - targets: [ arm64-macos ]\n    clients: [ Foo ]\n').read_text()
                if representation == 'properties':
                    text = text.replace('install-name: /restricted', 'install-name: &name /restricted')
            provider = self.root/'restricted.tbd'
            provider.write_text(text)
            if representation == 'binary':
                definition = self.obj('provider', '.text\n.globl _foo\n_foo: ret\n', 'arm64-apple-macos11')
                result, provider = self.link('ld64.lld', [definition], [*self.flags(), '-umbrella', 'System', '-allowable_client', 'Foo'], output='provider.dylib', reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            for extra in [['-install_name', '/x/libFoo.dylib'], ['-install_name', '/System.framework/System'], ['-umbrella', 'System']]:
                flags = [*self.flags(), *extra]
                self.expect_reference('ld64.lld', [obj, provider], flags, success=False)
                self.compare('ld64.lld', [obj, provider], flags, success=False)
            allowed = [*self.flags(), '-client_name', 'Foo']
            self.expect_reference('ld64.lld', [obj, provider], allowed)
            self.compare('ld64.lld', [obj, provider], allowed)

    def wasm_obj(self):
        source = self.root/'input.c'
        source.write_text('int p=51509; int read(void){return p;}\n')
        output = self.root/'input.o'
        self.checked(['clang', '--target=wasm32', '-c', source, '-o', output])
        return output

    def wasm_run(self, output, function, expected):
        if shutil.which('node'):
            result = self.checked(['node', '-e', 'WebAssembly.instantiate(require("fs").readFileSync(process.argv[1])).then(x=>console.log(x.instance.exports[process.argv[2]]()))', output, function])
            self.assertEqual(int(result), expected)

    def test_wasm_F437_malformed_producers_rejected(self):
        obj = self.wasm_obj()
        original = obj.read_bytes()
        for fields, valid in [([('bogus', ['tool'])], False), ([('language', ['C11', 'C11'])], False), ([('language', ['C']), ('language', ['Rust'])], False), ([('language', ['C', 'Rust']), ('processed-by', ['C'])], True)]:
            payload = uint(len(fields))
            for field, tools in fields:
                payload += name(field)+uint(len(tools))+b''.join(name(tool)+name('1') for tool in tools)
            obj.write_bytes(replace_custom(original, 'producers', lambda _: payload))
            flags = ['--no-entry', '--export=read']
            self.expect_reference('wasm-ld', [obj], flags, success=valid)
            output, _ = self.compare('wasm-ld', [obj], flags, success=valid)
            if valid:
                self.wasm_run(output, 'read', 51509)

    def test_wasm_F438_table_limits_come_from_definition(self):
        declaration = self.root/'reference.s'
        declaration.write_text('.tabletype tB, externref\n.functype size () -> (i32)\n.globl size\nsize:\n.functype size () -> (i32)\ntable.size tB\nend_function\n')
        ref = self.root/'reference.o'
        self.checked(['llvm-mc', '-triple=wasm32', '-mattr=+reference-types', '-filetype=obj', declaration, '-o', ref])
        for minimum in [7, 11, 4]:
            definition = self.root/'definition.s'
            definition.write_text(f'.tabletype tB, externref, {minimum}, 20\n.globl tB\ntB:\n')
            obj = self.root/'definition.o'
            self.checked(['llvm-mc', '-triple=wasm32', '-mattr=+reference-types', '-filetype=obj', definition, '-o', obj])
            for inputs in [[obj, ref], [ref, obj]]:
                flags = ['--no-entry', '--export=size']
                reference = self.expect_reference('wasm-ld', inputs, flags)
                output, _ = self.compare('wasm-ld', inputs, flags)
                self.wasm_run(reference, 'size', minimum)
                self.wasm_run(output, 'size', minimum)

    def test_wasm_F439_future_linking_metadata_ignored(self):
        obj = self.wasm_obj()
        original = obj.read_bytes()
        def segment_flags(payload):
            version, at = read_uint(payload, 0)
            out = uint(version)
            for kind, body in wasm_sections(b'\0asm\1\0\0\0'+payload[at:]):
                if kind == 5:
                    count, pos = read_uint(body, 0)
                    rebuilt = uint(count)
                    for _ in range(count):
                        size, start = read_uint(body, pos)
                        end = start+size
                        alignment, pos = read_uint(body, end)
                        flags, pos = read_uint(body, pos)
                        rebuilt += uint(size)+body[start:end]+uint(alignment)+uint(flags | 8)
                    body = rebuilt
                out += section(kind, body)
            return out
        for transform in [lambda payload: payload+section(9, b'\1\2\3'), segment_flags, lambda payload: segment_flags(payload)+section(9, b'\xff')]:
            obj.write_bytes(replace_custom(original, 'linking', transform))
            flags = ['--no-entry', '--export=read']
            reference = self.expect_reference('wasm-ld', [obj], flags)
            output, _ = self.compare('wasm-ld', [obj], flags)
            self.wasm_run(reference, 'read', 51509)
            self.wasm_run(output, 'read', 51509)


def load_tests(loader, tests, pattern):
    if not TEST_FORMAT:
        return tests
    if TEST_FORMAT not in {'elf', 'macho', 'pe', 'wasm'}:
        raise ValueError('BALD_TEST_FORMAT must be elf, macho, pe or wasm')
    return unittest.TestSuite(Inputs(method) for method in loader.getTestCaseNames(Inputs)
                              if method.startswith('test_'+TEST_FORMAT+'_'))


if __name__ == '__main__':
    Inputs.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
