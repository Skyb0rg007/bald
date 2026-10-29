#!/usr/bin/env python3
"""Oldest twenty PE: COMDAT order, import wrap, LTO imports and GNU IAT GC."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from correctness_completion_support import Audit
from reference_lld import reference_lld

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binaries', type=Path, required=True)
parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
parser.add_argument('--reference-only', action='store_true')
options, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


def pe_sections(image):
    data = image.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    table = pe + 24 + optional
    result = {}
    for n in range(count):
        at = table + 40 * n
        name = data[at:at + 8].split(b'\0')[0].decode()
        extent, rva, size, offset = struct.unpack_from('<IIII', data, at + 8)
        result[name] = (rva, data[offset:offset + size], extent)
    return data, result


def pe_import_counts(image):
    data, sections = pe_sections(image)
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    optional = pe + 24
    wide = struct.unpack_from('<H', data, optional)[0] == 0x20b
    directory = optional + (112 if wide else 96)
    imports = struct.unpack_from('<I', data, directory + 8)[0]
    def offset(rva):
        for section_rva, content, _ in sections.values():
            if section_rva <= rva < section_rva + len(content):
                # Locate by the corresponding section's original file pointer.
                count = struct.unpack_from('<H', data, pe + 6)[0]
                table = optional + struct.unpack_from('<H', data, pe + 20)[0]
                for index in range(count):
                    at = table + index * 40
                    if struct.unpack_from('<I', data, at + 12)[0] == section_rva:
                        return struct.unpack_from('<I', data, at + 20)[0] + rva - section_rva
        raise AssertionError('unmapped import RVA ' + hex(rva))
    iat_start, iat_size = struct.unpack_from('<II', data, directory + 12 * 8)
    iat_end = offset(iat_start) + iat_size if iat_start else None
    def count_slots(rva, end=None):
        at, count = offset(rva), 0
        width = 8 if wide else 4
        while (end is None or at + width <= end) and int.from_bytes(data[at:at + width], 'little'):
            count += 1
            at += width
            assert count < 100000
        return count
    result = []
    if not imports:
        return result
    at = offset(imports)
    while any(data[at:at + 20]):
        lookup, _, _, name, iat = struct.unpack_from('<5I', data, at)
        label = data[offset(name):].split(b'\0', 1)[0].decode()
        lookup_count, iat_count = count_slots(lookup or iat), count_slots(iat, iat_end)
        if lookup_count == iat_count:
            width = 8 if wide else 4
            first, second = offset(lookup or iat), offset(iat)
            assert data[first:first + lookup_count * width] == data[second:second + iat_count * width], 'IAT/ILT order mismatch'
        result.append((label, lookup_count, iat_count))
        at += 20
    return result


class Pe(Audit):
    binary = options.binaries.resolve() / ('bald-pe' if options.frontend == 'native' else 'bald')

    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)

    def image(self, flavor, objects, flags=(), reference=False, output='out.exe', warm=False):
        destination = self.root / output
        binary = (reference_lld(flavor) if flavor != 'ld' else 'x86_64-w64-mingw32-ld') if reference else self.root / flavor
        process = [] if reference else ['--no-fork', '--threads=1']
        if warm:
            process += ['--stats', '/incremental'] if flavor == 'lld-link' else ['--stats', '--incremental']
        out = ['/out:' + str(destination)] if flavor == 'lld-link' else ['-o', str(destination)]
        command = [binary, *process, *flags, *objects, *out]
        result = self.tool(command, cache=warm)
        if os.environ.get('BALD_COMPLETION_ROUTES'):
            entry = {'test': self.id(), 'reference': reference, 'warm': warm,
                     'command': list(map(str, command)), 'status': result.returncode,
                     'stderr': result.stderr.decode(errors='replace'),
                     'sha256': hashlib.sha256(destination.read_bytes()).hexdigest() if result.returncode == 0 else None}
            with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                stream.write(json.dumps(entry) + '\n')
        return result, destination

    def good(self, *args, **kwargs):
        result, image = self.image(*args, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return image

    def execute(self, image, status):
        result = subprocess.run(['wine', image], cwd=self.root,
                                env=dict(os.environ, WINEDEBUG='-all', WINEDLLOVERRIDES='winedbg.exe=d'),
                                capture_output=True, timeout=90)
        self.assertEqual(result.returncode, status, (result.stdout + result.stderr).decode(errors='replace')[-4000:])

    def objects(self, local=False, real=False):
        target = 'x86_64-pc-windows-msvc'
        dll = self.obj('dll', '.text\n.def foo;.scl 2;.type 32;.endef\n.def __wrap_foo;.scl 2;.type 32;.endef\n.globl foo\nfoo: mov $2,%eax; ret\n.globl __wrap_foo\n__wrap_foo: mov $101,%eax; ret\n', target)
        self.good('lld-link', [dll], ['/dll', '/noentry', '/export:foo', *([] if local else ['/export:__wrap_foo']), '/implib:short.lib'], reference=True, output='d.dll')
        (self.root / 'd.def').write_text('LIBRARY d.dll\nEXPORTS\nfoo\n' + ('' if local else '__wrap_foo\n'))
        self.checked(['x86_64-w64-mingw32-dlltool', '-d', 'd.def', '-l', 'gnu.a'])
        caller = self.obj('caller', '.text\n.globl entry\nentry: sub $40,%rsp; call *__imp_foo(%rip); add $40,%rsp; ret\n', target)
        if local:
            code = 'sub $40,%rsp; call __real_foo; add $75,%eax; add $40,%rsp; ret' if real else 'mov $77,%eax; ret'
            wrapper = self.obj('wrapper', '.text\n.def __wrap_foo;.scl 2;.type 32;.endef\n.globl __wrap_foo\n__wrap_foo: ' + code + '\n', target)
            return caller, wrapper
        return (caller,)

    def test_F1285_local_COMDAT_winner_input_order(self):
        small = self.obj('small', '.section .text$code,"xr",largest,leader\n.globl leader\nleader:\nlocal: ret\n nop\n.section .rdata,"dr"\n.quad local\n', 'x86_64-pc-windows-msvc')
        large = self.obj('large', '.section .text$code,"xr",largest,leader\n.globl leader\nleader: ret\n nop\n nop\n nop\n', 'x86_64-pc-windows-msvc')
        entry = self.obj('entry', '.text\n.globl entry\nentry: call leader\nret\n', 'x86_64-pc-windows-msvc')
        for order, succeeds in [([small, large], True), ([large, small], False)]:
            for reference in ([True] if options.reference_only else [True, False]):
                with self.subTest(order=order, reference=reference):
                    result, image = self.image('lld-link', [entry, *order], ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:ref,noicf'], reference)
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr.decode())
                    if succeeds:
                        data, sections = pe_sections(image)
                        pe = struct.unpack_from('<I', data, 0x3c)[0]
                        base = struct.unpack_from('<Q', data, pe + 48)[0]
                        text_rva, text, _ = sections['.text']
                        target = base + text_rva + 5 + struct.unpack_from('<i', text, 1)[0]
                        local = struct.unpack_from('<Q', sections['.rdata'][1])[0]
                        self.assertNotEqual(local, target)
                        self.assertEqual(text[local - base - text_rva:local - base - text_rva + 2], b'\xc3\x90')

    def test_F1285_displaced_local_body_remains_distinct_at_runtime(self):
        small = self.obj('small-run', '.section .text$code,"xr",largest,leader\n.globl leader\nleader:\nlocal:mov $7,%eax;ret\n.section .rdata,"dr"\n.globl old_pointer\nold_pointer:.quad local\n', 'x86_64-pc-windows-msvc')
        large = self.obj('large-run', '.section .text$code,"xr",largest,leader\n.globl leader\nleader:mov $42,%eax;ret;nop;nop\n', 'x86_64-pc-windows-msvc')
        entry = self.obj('entry-run', '.text\n.globl entry\nentry:sub $40,%rsp;call leader;mov %eax,32(%rsp);call *old_pointer(%rip);add 32(%rsp),%eax;add $40,%rsp;ret\n', 'x86_64-pc-windows-msvc')
        for gc in ['ref', 'noref']:
            for reference in ([True] if options.reference_only else [True, False]):
                with self.subTest(gc=gc, reference=reference):
                    image = self.good('lld-link', [entry, small, large], ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:' + gc + ',noicf'], reference)
                    self.execute(image, 49)

    def test_F1285_nonleader_external_aliases_preserve_original_identity(self):
        for local_reference in [False, True]:
            small = self.obj('small-alias', '.section .text$c,"xr",largest,leader\n.globl leader,helper\nleader:\nlocal:\nhelper:mov $7,%eax;ret\n' + ('.section .rdata,"dr"\n.quad local\n' if local_reference else ''), 'x86_64-pc-windows-msvc')
            entry = self.obj('entry-alias', '.text\n.globl entry\nentry:sub $40,%rsp;call helper;mov %eax,32(%rsp);call leader;add 32(%rsp),%eax;add $40,%rsp;ret\n', 'x86_64-pc-windows-msvc')
            for duplicate in [False, True]:
                large = self.obj('large-alias', '.section .text$c,"xr",largest,leader\n.globl leader\nleader:\n' + ('.globl helper\nhelper:\n' if duplicate else '') + 'mov $42,%eax;ret;nop;nop\n', 'x86_64-pc-windows-msvc')
                for gc in ['ref', 'noref']:
                    for reference in ([True] if options.reference_only else [True, False]):
                        with self.subTest(local_reference=local_reference, duplicate=duplicate, gc=gc, reference=reference):
                            result, image = self.image('lld-link', [entry, small, large], ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:' + gc + ',noicf'], reference)
                            self.assertEqual(result.returncode == 0, not duplicate, result.stderr.decode())
                            if not duplicate:
                                self.execute(image, 49)

    def test_F1285_retained_local_body_edit_matches_fresh(self):
        if options.reference_only:
            return
        small_source = '.section .text$code,"xr",largest,leader\n.globl leader\nleader:\nlocal:mov $7,%eax;ret\n.section .rdata,"dr"\n.globl old_pointer\nold_pointer:.quad local\n'
        small = self.obj('small-retained', small_source, 'x86_64-pc-windows-msvc')
        large = self.obj('large-retained', '.section .text$code,"xr",largest,leader\n.globl leader\nleader:mov $42,%eax;ret;nop;nop\n', 'x86_64-pc-windows-msvc')
        entry = self.obj('entry-retained', '.text\n.globl entry\nentry:sub $40,%rsp;call leader;mov %eax,32(%rsp);call *old_pointer(%rip);add 32(%rsp),%eax;add $40,%rsp;ret\n', 'x86_64-pc-windows-msvc')
        flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:noref,noicf', '/timestamp:0']
        for value in [7, 9]:
            self.obj('small-retained', small_source.replace('$7', '$' + str(value)), 'x86_64-pc-windows-msvc')
            image = self.good('lld-link', [entry, small, large], flags, warm=True)
            fresh = self.good('lld-link', [entry, small, large], [*flags, '/incremental'], output='fresh/out.exe')
            self.assertEqual(image.read_bytes(), fresh.read_bytes())
            self.execute(image, value + 42)
            result, image = self.image('lld-link', [entry, small, large], flags, warm=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(b'bald: null-link:', result.stderr)
            self.execute(image, value + 42)

    def test_F1288_wrap_import_libraries_and_local_wrapper(self):
        for local, real in [(False, False), (True, False)]:
            objects = self.objects(local, real)
            for library in ['gnu.a', 'short.lib']:
                for flavor in ['ld.lld', 'lld-link']:
                    flags = ['-m', 'i386pep', '--entry=entry', '--subsystem=console', '--wrap=foo'] if flavor == 'ld.lld' else ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/wrap:foo']
                    for reference in ([True] if options.reference_only else [True, False]):
                        with self.subTest(local=local, real=real, library=library, flavor=flavor, reference=reference):
                            image = self.good(flavor, [*objects, library], flags, reference)
                            self.execute(image, 77 if local else 101)

    def test_F1288_absent_archive_and_default_library_wrapper(self):
        caller, wrapper = self.objects(True)
        self.checked(['llvm-ar', 'rcs', 'wrapper.lib', wrapper])
        directive = self.obj('default-wrapper', '.section .drectve,"yn"\n.ascii " /defaultlib:wrapper.lib"\n', 'x86_64-pc-windows-msvc')
        for library in ['gnu.a', 'short.lib']:
            for mode in ['absent', 'archive', 'default-library']:
                objects = [caller, library]
                if mode == 'archive':
                    objects.append('wrapper.lib')
                elif mode == 'default-library':
                    objects.append(directive)
                for reference in ([True] if options.reference_only else [True, False]):
                    with self.subTest(library=library, mode=mode, reference=reference):
                        flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib' if mode != 'default-library' else '/libpath:' + str(self.root), '/wrap:foo']
                        if mode == 'absent' and library == 'gnu.a':
                            result, _ = self.image('lld-link', objects, flags, reference)
                            self.assertNotEqual(result.returncode, 0, result.stderr.decode())
                        else:
                            image = self.good('lld-link', objects, flags, reference)
                            self.execute(image, 2 if mode == 'absent' else 77)

        flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/wrap:foo']
        for root in ['/include:__wrap_foo', '/export:__wrap_foo']:
            for reference in ([True] if options.reference_only else [True, False]):
                with self.subTest(missing_root=root, reference=reference):
                    result, _ = self.image('lld-link', [caller, 'short.lib'], [*flags, root], reference)
                    self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        alias = self.obj('alias-caller', '.text\n.globl entry\nentry:call missing_alias;call *__imp_foo(%rip);ret\n.section .drectve,"yn"\n.ascii " /alternatename:missing_alias=__wrap_foo"\n', 'x86_64-pc-windows-msvc')
        for reference in ([True] if options.reference_only else [True, False]):
            result, _ = self.image('lld-link', [alias, 'short.lib'], flags, reference)
            self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        for weak in [False, True]:
            (self.root / 'optional.c').write_text('__declspec(dllimport) int foo(void);' + ('extern int __wrap_foo(void) __attribute__((weak));' if weak else '') + 'int entry(void){return foo()' + ('+(__wrap_foo?100:0)' if weak else '') + ';}\n')
            self.checked(['clang', '--target=x86_64-w64-mingw32', '-O1', *([] if weak else ['-flto']), '-c', 'optional.c', '-o', 'optional.obj'])
            for reference in ([True] if options.reference_only else [True, False]):
                with self.subTest(weak_wrapper=weak, ir=not weak, reference=reference):
                    image = self.good('lld-link', ['optional.obj', 'short.lib'], flags, reference)
                    self.execute(image, 2)

    def test_F1293_dllimport_local_definition_bitcode_matrix(self):
        for target in ['x86_64-pc-windows-msvc', 'i686-pc-windows-msvc']:
            for exported in [False, True]:
                (self.root / 'imp.c').write_text('__declspec(dllimport) int foo(int); int entry(void){return foo(2);}\n')
                (self.root / 'def.c').write_text(('__declspec(dllexport) ' if exported else '') + 'int foo(int x){return x*10;}\n')
                for source in ['imp', 'def']:
                    for kind in ['native', 'ir']:
                        self.checked(['clang', '--target=' + target, '-O2', *(['-flto'] if kind == 'ir' else []), '-c', source + '.c', '-o', source + '-' + kind + '.obj'])
                for imp, definition in [('ir', 'ir'), ('native', 'ir'), ('ir', 'native'), ('native', 'native')]:
                    for reverse in [False, True]:
                        objects = ['imp-' + imp + '.obj', 'def-' + definition + '.obj']
                        if reverse:
                            objects.reverse()
                        for reference in ([True] if options.reference_only else [True, False]):
                            with self.subTest(target=target, exported=exported, imp=imp, definition=definition, reverse=reverse, reference=reference):
                                image = self.good('lld-link', objects, ['/nodefaultlib', '/entry:entry', '/subsystem:console'], reference)
                                if exported or not reference:
                                    self.execute(image, 20)


    def test_F1299_GNU_import_GC_keeps_IAT_in_lockstep(self):
        dll = self.obj('gc-dll', '.text\n.globl f1\nf1: mov $1,%eax;ret\n.globl f2\nf2: mov $2,%eax;ret\n.globl f3\nf3: mov $3,%eax;ret\n', 'x86_64-pc-windows-msvc')
        self.good('lld-link', [dll], ['/dll', '/noentry', '/export:f1', '/export:f2', '/export:f3'], True, output='gc.dll')
        (self.root / 'gc.def').write_text('LIBRARY gc.dll\nEXPORTS\nf1\nf2\nf3\n')
        self.checked(['x86_64-w64-mingw32-dlltool', '-d', 'gc.def', '-l', 'gc.a'])
        caller = self.obj('gc-caller', '.text\n.globl entry\nentry: sub $40,%rsp; call f1; mov %eax,32(%rsp); call f3; add 32(%rsp),%eax; add $40,%rsp;ret\n.section .data$unused,"dw"\n.quad f2\n', 'x86_64-pc-windows-msvc')
        for reference in ([True] if options.reference_only else [True, False]):
            for gc in [False, True]:
                with self.subTest(reference=reference, gc=gc):
                    image = self.good('ld', [caller, 'gc.a'], ['-m', 'i386pep', '--entry=entry', '--subsystem=console', *(['--gc-sections'] if gc else [])], reference)
                    self.assertEqual(pe_import_counts(image), [('gc.dll', 3, 3)])
                    self.execute(image, 4)


if __name__ == '__main__':
    import unittest
    unittest.main()
