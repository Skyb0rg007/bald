#!/usr/bin/env python3
"""F71: selected provider bytes and suppression identity across retained searches."""
import os
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_pe_image import Pe

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Search(Audit):
    def setUp(self):
        super().setUp()
        self.entry = self.obj('entry', '.text\n.globl entry\nentry:ret\n.data\n.quad value\n', 'x86_64-windows-msvc')
        self.flags = ['/entry:entry', '/subsystem:console', '/timestamp:0', '/opt:noref,noicf']

    def library(self, directory, value, name='choice'):
        folder = self.root / directory
        folder.mkdir(exist_ok=True)
        obj = self.obj('provider', f'.data\n.globl value\nvalue:.long {value}\n', 'x86_64-windows-msvc')
        archive = folder / (name+'.lib')
        archive.unlink(missing_ok=True)
        self.checked(['llvm-ar', 'rcs', archive, obj])
        return archive

    def selected(self, objects, flags, expected=None, success=True):
        result, reference = self.link('lld-link', objects, [*self.flags, *flags], reference=True, output='reference')
        self.assertEqual(result.returncode == 0, success, (flags, result.stderr))

        image, _ = self.compare('lld-link', objects, [*self.flags, *flags], success=success)
        if success:
            for path in [reference, image]:
                pe = Pe(path)
                data = pe.sections[b'.data'][1]
                target = pe.integer(data)-pe.base
                self.assertEqual(pe.integer(target, 4), expected)
        else:
            self.assertIn(b'value', result.stderr)

    def test_f71_precedence_cwd_libpath_environment_and_new_candidates(self):
        first = self.library('first', 11)
        second = self.library('second', 22)
        self.library('environment', 33)
        old = os.environ.get('LIB')
        self.addCleanup(lambda: os.environ.pop('LIB', None) if old is None else os.environ.__setitem__('LIB', old))
        os.environ['LIB'] = str(self.root/'environment')
        for directive in [False, True]:
            request = self.obj('request', '.section .drectve,"yn"\n.ascii " /defaultlib:choice"\n', 'x86_64-windows-msvc')
            objects = [self.entry, *([request] if directive else [])]
            default = [] if directive else ['/defaultlib:choice']
            for paths, expected in [(['first','second'],11), (['second','first'],22), ([],33)]:
                self.selected(objects, [*default, *['/libpath:'+str(self.root/p) for p in paths]], expected)
            # A previously absent higher-priority path must invalidate a retained proof.
            self.library('.', 44)
            self.selected(objects, [*default, '/libpath:'+str(first.parent)], 44)
            (self.root/'choice.lib').unlink()
            self.selected(objects, [*default, '/libpath:'+str(first.parent)], 11)
            self.selected(objects, ['/nodefaultlib', str(second)], 22)

    def test_f71_suppression_spelling_path_aliases_and_explicit_controls(self):
        library = self.library('libs', 51)
        (self.root/'alias.lib').symlink_to(library)
        for request in ['choice', 'choice.lib', str(library), str(library.parent/'..'/'libs'/'choice.lib')]:
            for suppress in ['choice', 'choice.lib', 'CHOICE', 'CHOICE.LIB', str(library)]:
                self.selected([self.entry], ['/libpath:'+str(library.parent), '/defaultlib:'+request, '/nodefaultlib:'+suppress], 51, success='/../' in request)
        # Canonical file identity deduplicates loads, but suppression uses requested spelling.
        self.selected([self.entry], ['/defaultlib:alias', '/nodefaultlib:'+str(library)], 51)
        self.selected([self.entry], ['/defaultlib:alias', '/nodefaultlib:alias'], success=False)
        self.selected([self.entry, library], ['/nodefaultlib', '/defaultlib:nonexistent'], 51)
        # Suppressed missing libraries must never be opened.
        self.selected([self.entry, library], ['/defaultlib:nonexistent', '/nodefaultlib:nonexistent'], 51)

    def test_f71_host_case_folding_controls_directive_spelling(self):
        library = self.library('libs', 51)
        case_sensitive = not library.with_name('CHOICE.lib').exists()
        for suppression in ['choice', 'CHOICE']:
            directive = self.obj('suppress', f'.section .drectve,"yn"\n.ascii " /nodefaultlib:{suppression} /defaultlib:choice"\n', 'x86_64-windows-msvc')
            self.selected([self.entry, directive], ['/libpath:'+str(library.parent)], 51,
                          success=case_sensitive and suppression == 'CHOICE')

    def test_f71_existing_mixed_case_library_is_resolved_before_folding(self):
        library = self.library('MixedDir', 82, 'Mixed')
        for name in ['Mixed', 'Mixed.lib', str(library)]:
            self.selected([self.entry], ['/libpath:'+str(library.parent), '/defaultlib:'+name, '/nodefaultlib:'+name], success=False)

    def test_f71_mingw_frontends_and_disallowlib_alias(self):
        library = self.library('libs', 91)
        directive = self.obj('mingw', '.section .drectve,"yn"\n.ascii " /defaultlib:choice"\n', 'x86_64-windows-msvc')
        self.selected([self.entry,directive], ['/lldmingw', '/libpath:'+str(library.parent)], 91)
        self.selected([self.entry,directive], ['/lldmingw', '/libpath:'+str(library.parent), '/nodefaultlib:choice'], success=False)
        self.selected([self.entry], ['/libpath:'+str(library.parent), '/defaultlib:choice', '/disallowlib:CHOICE'], success=False)
        for reference in [True, False]:
            result, image = self.link('ld.lld', [self.entry,directive], ['-m','i386pep','-e','entry','-L'+str(library.parent)], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            pe = Pe(image)
            self.assertEqual(pe.integer(pe.integer(pe.sections[b'.data'][1])-pe.base,4), 91)

    def test_f71_directive_order_quoted_names_and_selected_member_requests(self):
        library = self.library('quoted dir', 63, 'two words')
        for order, success in [(' /defaultlib:"two words" /nodefaultlib:"two words"', True),
                               (' /nodefaultlib:"two words" /defaultlib:"two words"', False)]:
            directive = self.obj('directive', '.section .drectve,"yn"\n.ascii '+repr(order).replace("'", '"').replace('"two words"', '\\"two words\\"')+'\n', 'x86_64-windows-msvc')
            self.selected([self.entry, directive], ['/libpath:'+str(library.parent)], 63, success)
        # A defaultlib discovered only after an archive extraction joins the fixed point.
        seed = self.obj('seed', '.text\n.globl seed\nseed:ret\n.section .drectve,"yn"\n.ascii " /defaultlib:later"\n', 'x86_64-windows-msvc')
        archive = self.root/'seed.lib'
        self.checked(['llvm-ar', 'rcs', archive, seed])
        later = self.library('.', 77, 'later')
        self.selected([self.entry, archive], ['/include:seed'], 77)
        # Unselected archive directives cannot open a missing library.
        later.unlink()
        self.selected([self.entry, archive, library], [], 63)
        (self.root/'ld.bfd').symlink_to(self.binary)
        for flavor in ['ld.bfd']:
            # GNU frontend ignores /DEFAULTLIB directives; lld-link /lldmingw reads them.
            result, _ = self.link(flavor, [self.entry, seed], ['-m','i386pep','-e','entry'])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'value', result.stderr)
            self.assertNotIn(b'cannot find default library', result.stderr)


if __name__ == '__main__':
    unittest.main()
