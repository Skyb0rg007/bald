#!/usr/bin/env python3
"""Reference-backed F1304/F1313/F1315/F1316 regressions and retained-link controls."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')


class FirstHalfRoot(Audit):
    def arms(self):
        return [True] if REFERENCE_ONLY else [True, False]

    def shared(self, name, source):
        obj = self.obj(name, source)
        path = self.root / (name + '.so')
        self.checked(['/usr/bin/ld', '-shared', obj, '-o', path])
        return path

    def verify(self, flavor, objects, flags, success, diagnostic=None):
        for reference in self.arms():
            result, path = self.link(flavor, objects, flags, reference=reference)
            self.assertEqual(result.returncode == 0, success,
                             (flavor, reference, flags, result.stderr))
            if diagnostic and not success:
                self.assertIn(diagnostic, result.stderr)
        if not REFERENCE_ONLY:
            self.compare(flavor, objects, flags, success=success)
            self.compare(flavor, objects, flags, success=success)

    def test_F1304_plain_reference_preserves_explicit_default_version(self):
        script = self.root / 'versions.map'
        script.write_text('V1 { global: foo; }; V2 { global: foo; } V1;')
        ref = self.obj('ref', '.globl use\nuse: jmp foo@PLT\n')
        for spelling in ['@@', '@@@']:
            definition = self.obj('version', '.globl impl\n.type impl,@function\nimpl:ret\n'
                                  + '.symver impl,foo' + spelling + 'V2\n')
            for objects in [[definition], [definition, ref], [ref, definition]]:
                self.verify('ld.lld', objects,
                            ['-shared', '--fatal-warnings', '--version-script=' + str(script)], True)
        # Ordinary duplicate assignments must still trigger fatal warnings.
        definition = self.obj('ordinary', '.globl foo\n.type foo,@function\nfoo:ret\n')
        self.verify('ld.lld', [definition, ref],
                    ['-shared', '--fatal-warnings', '--version-script=' + str(script)], False)

    def test_F1313_weak_and_strong_references_check_both_DSO_orders(self):
        tls = self.shared('tls', '.section .tdata,"awT",@progbits\n.globl xv\n.type xv,@tls_object\nxv:.long 1\n')
        data = self.shared('plain', '.data\n.globl xv\n.type xv,@object\nxv:.long 2\n')
        unused = self.obj('unused', '.globl _start\n_start:ret\n')
        for binding in ['.weak', '.globl']:
            ref = self.obj('reference', '.globl _start\n_start:ret\n.data\n' + binding + ' xv\n.quad xv\n')
            for libraries in [[data, tls], [tls, data]]:
                self.verify('bald', [ref, *libraries], ['--no-as-needed'], False, b'TLS')
        # Unused unconditional DSO collisions are checked too; dropped ones are not.
        for libraries in [[data, tls], [tls, data]]:
            self.verify('bald', [unused, *libraries], ['--no-as-needed'], False, b'TLS')
            self.verify('bald', [unused, *libraries], ['--as-needed'], True)

    def test_F1315_link_order_notes_do_not_supply_intrinsic_GC_roots(self):
        for flags in ['o', 'ao', '', 'a']:
            order = ',.text.g' if 'o' in flags else ''
            obj = self.obj('notes', '.globl _start\n.section .text._start,"ax"\n_start:ret\n'
                           '.section .text.f,"ax"\nf:ret\n.section .text.g,"ax"\ng:ret\n'
                           + '.section .note.x,"' + flags + '",@note' + order
                           + '\n.long 4,8,1\n.ascii "abc\\0"\n.quad f\n')
            for flavor in ['bald', 'ld.lld']:
                expected = 'o' not in flags and (flavor == 'bald' or 'a' in flags)
                for reference in self.arms():
                    result, path = self.link(flavor, [obj], ['--gc-sections'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    symbols = self.checked(['nm', path]).splitlines()
                    self.assertEqual(any(row.endswith(b' f') for row in symbols), expected,
                                     (flags, flavor, reference, symbols))
                if not REFERENCE_ONLY:
                    self.compare(flavor, [obj], ['--gc-sections'])
                    self.compare(flavor, [obj], ['--gc-sections'])

    def test_F1315_live_linked_sections_keep_note_relocation_targets(self):
        for flags in ['o', 'ao']:
            obj = self.obj('live-note', '.globl _start\n.section .text._start,"ax"\n_start:ret\n'
                           '.section .text.f,"ax"\nf:ret\n'
                           + '.section .note.x,"' + flags + '",@note,.text._start\n'
                           + '.long 4,8,1\n.ascii "abc\\0"\n.quad f\n')
            for flavor in ['bald', 'ld.lld']:
                for reference in self.arms():
                    result, path = self.link(flavor, [obj], ['--gc-sections'], reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(any(row.endswith(b' f') for row in self.checked(['nm', path]).splitlines()))
                if not REFERENCE_ONLY:
                    self.compare(flavor, [obj], ['--gc-sections'])
                    self.compare(flavor, [obj], ['--gc-sections'])

    def test_F1315_multiple_note_dependents_preserve_every_live_edge(self):
        source = '.globl _start\n.section .text._start,"ax"\n_start:ret\n.section .text.dead,"ax"\ndead:ret\n'
        for i in range(12):
            linked = '.text._start' if i < 8 else '.text.dead'
            source += (f'.section .text.f{i},"ax"\nf{i}:ret\n'
                       f'.section .note.edge{i},"o",@note,{linked}\n'
                       f'.long 4,8,1\n.ascii "abc\\0"\n.quad f{i}\n')
        obj = self.obj('multiple-notes', source)
        for flavor in ['bald', 'ld.lld']:
            for reference in self.arms():
                result, path = self.link(flavor, [obj], ['--gc-sections'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                names = {row.split()[-1] for row in self.checked(['nm', path]).splitlines()}
                for i in range(12):
                    self.assertEqual(('f' + str(i)).encode() in names, i < 8)
            if not REFERENCE_ONLY:
                single_worker = path.read_bytes()
                result, parallel = self.link(flavor, [obj], ['--gc-sections', '--threads=4'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(parallel.read_bytes(), single_worker)
                self.compare(flavor, [obj], ['--gc-sections'])
                self.compare(flavor, [obj], ['--gc-sections'])

    def test_F1316_nonalloc_references_to_same_object_exclusions(self):
        for name in ['.debug_info', '.mymeta', '.data']:
            flags = 'aw' if name == '.data' else ''
            ref = '.section ' + name + ',"' + flags + '",@progbits\n.quad hidden\n'
            definition = '.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n'
            entry = '.text\n.globl _start\n_start:ret\n'
            same = self.obj('same', entry + ref + definition)
            separate_ref = self.obj('reference', entry + ref)
            separate_def = self.obj('definition', definition)
            for objects in [[same], [separate_ref, separate_def]]:
                for flavor in ['bald', 'ld.lld']:
                    self.verify(flavor, objects, [], flavor == 'ld.lld' and name != '.data')
        unused = self.obj('unused', entry + definition)
        self.verify('bald', [unused], [], True)
        # Explicitly discarded metadata has no surviving reference.
        script = self.root / 'discard.ld'
        script.write_text('SECTIONS { /DISCARD/ : { *(.debug_info) } } INSERT AFTER .text;')
        debug = self.obj('discarded', entry + '.section .debug_info,"",@progbits\n.quad hidden\n' + definition)
        self.verify('bald', [debug], ['-T', script], True)


if __name__ == '__main__':
    unittest.main()
