#!/usr/bin/env python3
"""Mach-O correctness backlog regressions; real inputs, no Apple SDK required.

Usage: test-macho-backlog.py BALD [unittest options]
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = reference_lld('ld64.lld')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        self.symbols = {}
        self.commands = {}
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', self.data, at)
            self.commands[cmd] = self.data[at:at + size]
            if cmd == 0x19:
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + 80 * i
                    sect = self.data[s:s + 16].rstrip(b'\0').decode()
                    seg = self.data[s + 16:s + 32].rstrip(b'\0').decode()
                    self.sections[seg, sect] = struct.unpack_from('<QQI', self.data, s + 32) + (struct.unpack_from('<I', self.data, s + 64)[0],)
            elif cmd == 2:
                symoff, count, stroff = struct.unpack_from('<III', self.data, at + 8)
                for i in range(count):
                    name, kind, _, _, value = struct.unpack_from('<IBBHQ', self.data, symoff + 16 * i)
                    if not kind & 0xe0:
                        start = stroff + name
                        self.symbols[self.data[start:self.data.index(0, start)].decode()] = value
            at += size

    def read(self, address, fmt='<Q'):
        for start, size, offset, _ in self.sections.values():
            if start <= address < start + size:
                return struct.unpack_from(fmt, self.data, offset + address - start)[0]
        raise AssertionError(f'unmapped address {address:#x}')


class Backlog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-macho-backlog-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def tool(self, *args, cache=False):
        result = subprocess.run(list(map(str, args)), capture_output=True, text=True,
                                env=dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else '0'), timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout + result.stderr

    def assemble(self, arch, source, name=None):
        self.serial += 1
        path = self.root / (name or f'input-{self.serial}.s')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool('clang', '-target', arch + '-apple-macos11', '-c', path, '-o', obj)
        return obj

    def link(self, arch, objects, flags=(), reference=False, cache=False, version='13'):
        self.serial += 1
        path = self.root / ('cached.dylib' if cache else f'image-{self.serial}.dylib')
        driver = [LLD] if reference else [BALD, '--no-fork', '--threads=1']
        log = self.tool(*driver, '-arch', arch, '-dylib', '-platform_version', 'macos', version, version,
                        *(['--incremental', '--stats'] if cache else []), *flags, *objects, '-o', path, cache=cache)
        return Image(path), log

    def link_patchable(self, arch, objects, flags=(), **kwargs):
        # Converted __init_offsets tables retain a same-shape byte proof,
        # not the general incremental placer (docs/macho-incremental.md).
        return self.link(arch, objects, [*flags, '-no_fixup_chains'], **kwargs)

    def test_incremental_member_losing_its_selected_definition_is_unloaded(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                main = self.assemble(arch, '.data\n.globl _ref\n_ref: .quad _libfn\n')
                provider = self.root / 'provider.tbd'
                provider.write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /provider\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _libfn ]\n...\n')
                def member(definition):
                    return self.assemble(arch, f'.text\n.globl {definition}\n{definition}: ret\nLctor: ret\n'
                                         '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad Lctor\n', 'selected.s')
                obj = member('_libfn')
                archive = self.root / 'selected.a'
                archive.unlink(missing_ok=True)
                self.tool('llvm-ar', 'rcs', archive, obj)
                original, _ = self.link_patchable(arch, [pad, main, archive, provider], cache=True)
                self.assertTrue(any(s[3] & 0xff == 9 for s in original.sections.values()))
                member('_spare')
                self.tool('llvm-ar', 'rcs', archive, obj)
                patched, _ = self.link_patchable(arch, [pad, main, archive, provider], cache=True)
                cold, _ = self.link_patchable(arch, [pad, main, archive, provider])
                reference, _ = self.link_patchable(arch, [pad, main, archive, provider], reference=True)
                for image in (cold, reference, patched):
                    self.assertFalse(any(s[3] & 0xff in (9, 22) for s in image.sections.values()))
                    self.assertNotIn('_spare', image.symbols)

    def test_incremental_archive_selection_drops_obsolete_constructors(self):
        for arch in ('arm64', 'x86_64'):
            for edit in ('remove', 'define', 'weaken', 'member', 'cycle'):
                with self.subTest(arch=arch, edit=edit):
                    # Each transition gets independent state and output.
                    import shutil
                    shutil.rmtree(self.root / 'cache', ignore_errors=True)
                    pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n.subsections_via_symbols\n')
                    main_source = '.data\n.globl _ref\n_ref: .quad _libfn\n'
                    main = self.assemble(arch, main_source, 'main.s')
                    member_source = '.text\n.globl _libfn\n_libfn: ret\n'
                    if edit in ('member', 'cycle'):
                        member_source += '.data\n.quad _helper\n'
                    else:
                        member_source += '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _libfn\n'
                    member = self.assemble(arch, member_source, 'member.s')
                    helper = self.assemble(arch, '.text\n.globl _helper\n_helper: ret\n'
                                           '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _helper\n'
                                           + ('.data\n.quad _libfn\n' if edit == 'cycle' else ''), 'helper.s')
                    archive = self.root / 'lib.a'
                    archive.unlink(missing_ok=True)
                    self.tool('llvm-ar', 'rcs', archive, member, *([helper] if edit in ('member', 'cycle') else []))
                    original, _ = self.link_patchable(arch, [pad, main, archive], cache=True)
                    dropped = '_helper' if edit == 'member' else '_libfn'
                    self.assertIn(dropped, original.symbols)
                    # A body edit retaining its references remains patchable.
                    self.assemble(arch, main_source + '.quad 1\n', 'main.s')
                    _, log = self.link_patchable(arch, [pad, main, archive], cache=True)
                    self.assertIn('patch-link:', log)
                    if edit == 'member':
                        self.assemble(arch, '.text\n.globl _libfn\n_libfn: ret\n', 'member.s')
                        self.tool('llvm-ar', 'rcs', archive, member, helper)
                    else:
                        replacement = {'remove': '.quad 0\n', 'cycle': '.quad 0\n',
                                       'define': '.quad _libfn\n.globl _libfn\n_libfn: .quad 0\n',
                                       'weaken': '.quad _libfn\n.weak_reference _libfn\n'}[edit]
                        self.assemble(arch, '.data\n.globl _ref\n_ref: ' + replacement, 'main.s')
                    patched, log = self.link_patchable(arch, [pad, main, archive], cache=True)
                    if edit == 'weaken':
                        self.assertIn('patch-link:', log)
                    cold, _ = self.link_patchable(arch, [pad, main, archive])
                    reference, _ = self.link_patchable(arch, [pad, main, archive], reference=True)
                    for mode, image in (('cold', cold), ('reference', reference), ('patched', patched)):
                        self.assertEqual(any(value[3] & 0xff in (9, 22) for value in image.sections.values()), edit == 'weaken', mode)
                        if edit not in ('define', 'weaken'):
                            self.assertNotIn(dropped, image.symbols)
                        if edit == 'define':
                            self.assertEqual(image.read(image.symbols['_libfn']), 0)

    def test_redundant_archive_demands_remain_patchable(self):
        for arch in ('arm64', 'x86_64'):
            for root in ('loose', 'weak', 'transitive', 'command', 'cycle'):
                with self.subTest(arch=arch, root=root):
                    import shutil
                    shutil.rmtree(self.root / 'cache', ignore_errors=True)
                    pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                    main = self.assemble(arch, '.data\n.globl _ref\n_ref: .quad _libfn\n', 'main.s')
                    other = self.assemble(arch, '.data\n.quad ' + ('_bridge' if root in ('transitive', 'cycle') else '_libfn') + '\n'
                                          + ('.weak_reference _libfn\n' if root == 'weak' else ''), 'other.s')
                    member = self.assemble(arch, '.text\n.globl _libfn\n_libfn: ret\n'
                                           '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _libfn\n'
                                           + ('.data\n.quad _bridge\n' if root == 'cycle' else ''), 'member.s')
                    bridge = self.assemble(arch, '.text\n.globl _bridge\n_bridge: ret\n.data\n.quad _libfn\n', 'bridge.s')
                    archive = self.root / 'retained.a'
                    archive.unlink(missing_ok=True)
                    self.tool('llvm-ar', 'rcs', archive, member, *([bridge] if root in ('transitive', 'cycle') else []))
                    objects = [pad, main, *([other] if root != 'command' else []), archive]
                    flags = ['-u', '_libfn'] if root == 'command' else []
                    self.link_patchable(arch, objects, flags, cache=True)
                    self.assemble(arch, '.data\n.globl _ref\n_ref: .quad 0\n', 'main.s')
                    patched, log = self.link_patchable(arch, objects, flags, cache=True)
                    self.assertIn('patch-link:', log)
                    cold, _ = self.link_patchable(arch, objects, flags)
                    reference, _ = self.link_patchable(arch, objects, flags, reference=True)
                    for image in (patched, cold, reference):
                        self.assertIn('_libfn', image.symbols)
                        self.assertTrue(any(s[3] & 0xff in (9, 22) for s in image.sections.values()))

    def test_all_changed_roots_cannot_certify_each_other(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                mains = [self.assemble(arch, '.data\n.quad _libfn\n', f'root-{i}.s') for i in range(2)]
                member = self.assemble(arch, '.text\n.globl _libfn\n_libfn: ret\n'
                                       '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _libfn\n')
                archive = self.root / 'roots.a'
                archive.unlink(missing_ok=True)
                self.tool('llvm-ar', 'rcs', archive, member)
                self.link(arch, [pad, *mains, archive], cache=True)
                for i in range(2):
                    self.assemble(arch, '.data\n.quad 0\n', f'root-{i}.s')
                patched, _ = self.link(arch, [pad, *mains, archive], cache=True)
                cold, _ = self.link(arch, [pad, *mains, archive])
                for image in (patched, cold):
                    self.assertNotIn('_libfn', image.symbols)
                    self.assertFalse(any(s[3] & 0xff in (9, 22) for s in image.sections.values()))

    def test_competing_archive_provider_requires_replanning(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                main = self.assemble(arch, '.data\n.quad _libfn\n', 'main.s')
                earlier = self.assemble(arch, '.text\n.globl _alternate\n_alternate: ret\n', 'earlier.s')
                selected = self.assemble(arch, '.text\n.globl _libfn, _alternate\n_libfn: ret\n_alternate: ret\n'
                                         '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _libfn\n', 'selected.s')
                archive = self.root / 'competing.a'
                archive.unlink(missing_ok=True)
                self.tool('llvm-ar', 'rcs', archive, earlier, selected)
                objects = [pad, main, archive]
                # A changed root moves the demand from the selected member to
                # the earlier provider. Forcing _alternate from the beginning
                # would extract both strong definitions and invalidate the seed.
                flags = []
                original, _ = self.link(arch, objects, flags, cache=True)
                reference, _ = self.link(arch, objects, flags, reference=True)
                for image in (original, reference):
                    self.assertIn('_libfn', image.symbols)
                self.assemble(arch, '.data\n.quad _alternate\n', 'main.s')
                patched, _ = self.link(arch, objects, flags, cache=True)
                cold, _ = self.link(arch, objects, flags)
                reference, _ = self.link(arch, objects, flags, reference=True)
                for image in (patched, cold, reference):
                    self.assertIn('_alternate', image.symbols)
                    self.assertNotIn('_libfn', image.symbols)
                    self.assertFalse(any(s[3] & 0xff in (9, 22) for s in image.sections.values()))

    def test_changed_member_can_drop_a_redundant_transitive_demand(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                main = self.assemble(arch, '.data\n.quad _left, _right\n')
                def arm(name, refers):
                    return self.assemble(arch, f'.text\n.globl _{name}\n_{name}: ret\n.data\n.quad ' + ('_helper' if refers else '0') + '\n', name + '.s')
                left, right = arm('left', True), arm('right', True)
                helper = self.assemble(arch, '.text\n.globl _helper\n_helper: ret\n'
                                       '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _helper\n')
                archive = self.root / 'transitive.a'
                archive.unlink(missing_ok=True)
                self.tool('llvm-ar', 'rcs', archive, left, right, helper)
                self.link_patchable(arch, [pad, main, archive], cache=True)
                arm('left', False)
                self.tool('llvm-ar', 'rcs', archive, left, right, helper)
                patched, log = self.link_patchable(arch, [pad, main, archive], cache=True)
                self.assertIn('patch-link:', log)
                cold, _ = self.link_patchable(arch, [pad, main, archive])
                reference, _ = self.link_patchable(arch, [pad, main, archive], reference=True)
                for image in (patched, cold, reference):
                    self.assertIn('_helper', image.symbols)
                    self.assertTrue(any(s[3] & 0xff in (9, 22) for s in image.sections.values()))

    def test_init_is_rejected_for_an_executable(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                obj = self.assemble(arch, '.text\n.globl _main,_first\n_main:ret\n_first:ret\n')
                output = self.root / 'invalid-init'
                result = subprocess.run([BALD, '--no-fork', '-arch', arch, '-platform_version',
                                         'macos', '11', '11', '-static', '-e', '_main',
                                         '-init', '_first', obj, '-o', output],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('-init can only be used with -dynamiclib', result.stderr)
                self.assertFalse(output.exists())

    def test_legacy_initializer_moves_independently_of_another_export(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _entry\n_entry: ret\n.space 65536\n.subsections_via_symbols\n')
                provider = self.root / 'system.tbd'
                provider.write_text(f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ {arch}-macos ]\n    symbols: [ _unused ]\n...\n')
                output = self.root / 'executable'
                entry = None
                for nops in (0, 512, 0):
                    init = self.assemble(arch, '.text\n.globl _first\n_first:\n' + 'nop\n' * nops + 'ret\n.subsections_via_symbols\n', 'init.s')
                    log = self.tool(BALD, '--no-fork', '--threads=1', '--incremental', '--stats', '-arch', arch,
                                    '-platform_version', 'macos', '11', '11', '-dylib', '-init', '_first',
                                    '-no_fixup_chains', pad, init, provider, '-o', output, cache=True)
                    if entry is not None:
                        self.assertIn('patch-link:', log)
                    image = Image(output)
                    self.assertEqual(struct.unpack_from('<Q', image.commands[0x1a], 8)[0], image.symbols['_first'])
                    if entry is None:
                        entry = image.symbols['_entry']
                    self.assertEqual(image.symbols['_entry'], entry)

    def test_retaining_old_members_must_not_select_an_extra_provider(self):
        for arch in ('arm64', 'x86_64'):
            with self.subTest(arch=arch):
                import shutil
                shutil.rmtree(self.root / 'cache', ignore_errors=True)
                pad = self.assemble(arch, '.text\n.globl _pad\n_pad: .space 65536\n')
                main = self.assemble(arch, '.data\n.globl _ref\n_ref: .quad _f\n', 'main.s')
                earlier = self.assemble(arch, '.text\n.globl _shared\n_shared: ret\n', 'earlier.s')
                selected = self.assemble(arch, '.text\n.globl _f, _shared\n_f: ret\n_shared: ret\n', 'selected.s')
                bridge = self.assemble(arch, '.text\n.globl _c\n_c: ret\n.data\n.quad _f\n', 'bridge.s')
                archive = self.root / 'extra-provider.a'
                archive.unlink(missing_ok=True)
                self.tool('llvm-ar', 'rcs', archive, earlier, selected, bridge)
                objects = [pad, main, archive]
                # Initially only _f is demanded by the root, so the selected
                # member satisfies _shared as well. The changed root adds the
                # competing _shared demand before the bridge introduces _f.
                flags = ['-u', '_c']
                original, _ = self.link(arch, objects, flags, cache=True)
                reference, _ = self.link(arch, objects, flags, reference=True)
                for image in (original, reference):
                    self.assertIn('_f', image.symbols)
                self.assemble(arch, '.data\n.globl _ref\n_ref: .quad _shared\n', 'main.s')
                for cache in (True, False):
                    result = subprocess.run(list(map(str, [BALD, '--no-fork', '--threads=1',
                                            '-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13',
                                            '--incremental', '--stats', *flags, *objects, '-o', self.root / 'cached.dylib'])),
                                            capture_output=True, text=True,
                                            env=dict(os.environ, BALD_CACHE=str(self.root / 'cache') if cache else '0'))
                    self.assertNotEqual(result.returncode, 0, 'must match the cold duplicate-definition failure')
                    self.assertIn('duplicate symbol', result.stderr)
                reference = subprocess.run(list(map(str, [LLD, '-arch', arch, '-dylib',
                                            '-platform_version', 'macos', '13', '13', *flags,
                                            *objects, '-o', self.root / 'reference.dylib'])),
                                           capture_output=True, text=True)
                self.assertNotEqual(reference.returncode, 0)
                self.assertIn('duplicate symbol', reference.stderr)

    def test_explicit_chains_do_not_enable_offsets_on_older_targets(self):
        for arch in ('arm64', 'x86_64'):
            obj = self.assemble(arch, '.text\n.globl _first\n_first: ret\n')
            image, _ = self.link(arch, [obj], ['-init', '_first', '-fixup_chains'], version='11')
            self.assertNotIn(('__TEXT', '__init_offsets'), image.sections)
            self.assertEqual(struct.unpack_from('<Q', image.commands[0x1a], 8)[0], image.symbols['_first'])
            self.assertFalse(any(s[3] & 0xff == 9 for s in image.sections.values()))

    def test_legacy_init_needs_no_data_page(self):
        for arch, version in [('arm64', '11'), ('x86_64', '10.14')]:
            obj = self.assemble(arch, '.text\n.globl _first\n_first: ret\n')
            ordinary, _ = self.link(arch, [obj], version=version)
            image, _ = self.link(arch, [obj], ['-init', '_first'], version=version)
            self.assertEqual(struct.unpack_from('<Q', image.commands[0x1a], 8)[0], image.symbols['_first'])
            self.assertFalse(any(seg.startswith('__DATA') for seg, _ in image.sections))
            self.assertEqual(len(image.data), len(ordinary.data))
            command = self.tool('llvm-objdump', '--macho', '--private-headers', self.root / f'image-{self.serial}.dylib')
            self.assertIn('LC_ROUTINES_64', command)

    def test_init_command_precedes_aligned_source_pointers(self):
        for arch in ('arm64', 'x86_64'):
            obj = self.assemble(arch, '.text\n.globl _first, _second, _third\n_first: ret\n_second: ret\n_third: ret\n'
                                '.section __DATA_CONST,__aaa,mod_init_funcs\n.p2align 5\n.globl _aligned\n_aligned: .quad _second\n'
                                '.section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _third\n.subsections_via_symbols\n')
            for version in ('10.14', '11', '13'):
                for extra in ([], ['-no_fixup_chains']):
                    with self.subTest(arch=arch, version=version, extra=extra):
                        image, _ = self.link(arch, [obj], ['-init', '_first', *extra], version=version)
                        self.assertEqual(struct.unpack_from('<Q', image.commands[0x1a], 8)[0], image.symbols['_first'])
                        converted = version == '13' and not extra
                        self.assertEqual(('__TEXT', '__init_offsets') in image.sections, converted)
                        if converted:
                            start, size, offset, kind = image.sections['__TEXT', '__init_offsets']
                            self.assertEqual(kind & 0xff, 22)
                            pointers = list(struct.unpack_from('<' + 'I' * (size // 4), image.data, offset))
                            self.assertEqual(pointers, [image.symbols['_second'], image.symbols['_third']])
                            continue
                        sections = [(key, value) for key, value in image.sections.items() if value[3] & 0xff == 9]
                        sections.sort(key=lambda item: item[1][0])
                        pointers = [image.read(start + offset) for _, (start, size, _, _) in sections for offset in range(0, size, 8)]
                        classic = 0x80000022 in image.commands
                        if not classic:
                            pointers = [value & ((1 << 36) - 1) for value in pointers]
                        self.assertEqual(pointers, [image.symbols['_second'], image.symbols['_third']])
                        self.assertEqual(image.symbols['_aligned'] % 32, 0)
                        path = self.root / f'image-{self.serial}.dylib'
                        decoded = self.tool('llvm-objdump', '--macho', '--private-headers', path)
                        self.assertIn('LC_ROUTINES_64', decoded)
                        if classic:
                            rebases = self.tool('llvm-objdump', '--macho', '--rebase', path)
                            self.assertIn(f'0x{sections[0][1][0]:08X}', rebases)

    def test_large_arm64_section_reaches_thunks_in_both_directions(self):
        obj = self.assemble('arm64', '.text\n.globl _near\n_near: bl _far\nret\n'
                            '.globl _pad\n_pad: .space 0x8100000\n'
                            '.globl _far\n_far: bl _near\nret\n.subsections_via_symbols\n')
        for reference, flags in [(True, []), (False, ['-no_deduplicate']), (False, [])]:
            with self.subTest(reference=reference, flags=flags):
                image, _ = self.link('arm64', [obj], flags, reference=reference)
                for caller, callee in [('_near', '_far'), ('_far', '_near')]:
                    at, target = image.symbols[caller], image.symbols[callee]
                    branch = image.read(at, '<I')
                    self.assertEqual(branch >> 26, 0x25)  # BL
                    delta = branch & 0x3ffffff
                    if delta & 0x2000000:
                        delta -= 0x4000000
                    thunk = at + delta * 4
                    self.assertNotEqual(thunk, target)
                    adrp, add, br = (image.read(thunk + i * 4, '<I') for i in range(3))
                    self.assertEqual(adrp & 0x9f00001f, 0x90000010)
                    pages = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)
                    if pages & 0x100000:
                        pages -= 0x200000
                    self.assertEqual((thunk & ~0xfff) + pages * 4096 + ((add >> 10) & 0xfff), target)
                    self.assertEqual(br, 0xd61f0200)


if __name__ == '__main__':
    unittest.main()
