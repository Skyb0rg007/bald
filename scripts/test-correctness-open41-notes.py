#!/usr/bin/env python3
"""GNU note GC roots, SystemTap base, and LLD policy controls."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')

START = '.section .text._start,"ax"\n.globl _start\n_start:mov $7,%edi;mov $60,%eax;syscall\n'
BASE = '.section .stapsdt.base,"aG",@progbits,stapsdt,comdat\n.weak _.stapsdt.base\n.hidden _.stapsdt.base\n_.stapsdt.base:.byte 0\n'


class NoteRoots(Audit):
    def symbols(self, image):
        facts = elf(image)
        _, table = facts['sections']['.symtab']
        _, strings = facts['sections']['.strtab']
        symbols = {}
        for offset in range(0, len(table), 24):
            name, _, _, section, value, _ = struct.unpack_from('<IBBHQQ', table, offset)
            if section:
                symbols[strings[name:].split(b'\0', 1)[0].decode()] = value
        return symbols

    def images(self, flavor, objects, flags):
        result, image = self.link(flavor, objects, flags, output='reference', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        yield image
        if REFERENCE_ONLY:
            return
        for repeat in range(2):
            image, route = self.compare(flavor, objects, flags)
            if repeat:
                self.assertIn('null-link:', route)
            yield image

    def test_f1248_systemtap_note_keeps_probe_and_base_without_debug_roots(self):
        source = START + BASE + '''.section .text.probe,"ax"
.globl probe
probe:ret
.section .text.dead,"ax"
.globl dead
dead:ret
.section .note.stapsdt,"",@note
.balign 4
.long 8,29,3
.asciz "stapsdt"
.quad probe,_.stapsdt.base,0
.asciz "p","n",""
.balign 4
.section .debug_info,"",@progbits
.quad dead
'''
        obj = self.obj('usdt', source)
        for flavor in ['bald', 'ld.lld']:
            for partial in [False, True]:
                flags = ['--gc-sections', *(['-r', '-u', '_start'] if partial else ['-e', '_start'])]
                for image in self.images(flavor, [obj], flags):
                    symbols = self.symbols(image)
                    self.assertNotIn('dead', symbols)
                    self.assertEqual('probe' in symbols, flavor == 'bald')
                    self.assertEqual('_.stapsdt.base' in symbols, flavor == 'bald')
                    facts = elf(image)
                    self.assertIn('.note.stapsdt', facts['sections'])
                    if not partial and flavor == 'bald':
                        note = facts['sections']['.note.stapsdt'][1]
                        self.assertEqual(struct.unpack_from('<QQ', note, 20),
                                         (symbols['probe'], symbols['_.stapsdt.base']))
                    if not partial:
                        self.assertEqual(self.tool([image]).returncode, 7)

    def test_f1248_unreferenced_base_is_collectable_with_default_and_replacing_scripts(self):
        obj = self.obj('base', START + BASE)
        script = self.root / 'replace.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text*) } .stapsdt.base : { *(.stapsdt.base) } }\n')
        for flavor in ['bald', 'ld.lld']:
            for custom in [False, True]:
                flags = ['--gc-sections', '-e', '_start', *(['-T', script] if custom else [])]
                for image in self.images(flavor, [obj], flags):
                    self.assertEqual('_.stapsdt.base' in self.symbols(image), False)
                    self.assertEqual(self.tool([image]).returncode, 7)

    def test_f1248_only_ungrouped_notes_supply_edges_and_edits_recompute(self):
        provider = self.obj('provider', '.section .text.target,"ax"\n.globl target\ntarget:ret\n')
        for grouped in [False, True]:
            note = '.section .note.custom,"G",@note,note_group,comdat\n' if grouped else '.section .note.custom,"",@note\n'
            source = START + note + '.balign 4\n.long 4,8,1\n.asciz "abc"\n.quad target\n'
            obj = self.obj('note', source)
            for flavor in ['bald', 'ld.lld']:
                flags = ['--gc-sections', '-e', '_start']
                for image in self.images(flavor, [obj, provider], flags):
                    self.assertEqual('target' in self.symbols(image), flavor == 'bald' and not grouped)
                    self.assertEqual(self.tool([image]).returncode, 7)
                # Change the actual graph source, then reset it: each retained
                # image must equal a fresh link, including persistent input GC.
                for text in [source.replace('.quad target', '.quad 0'), source]:
                    obj = self.obj('note', text)
                    for image in self.images(flavor, [obj, provider], flags):
                        self.assertEqual('target' in self.symbols(image),
                                         flavor == 'bald' and not grouped and '.quad target' in text)

    def test_f1248_excluded_notes_do_not_root_final_sections_but_partial_notes_do(self):
        obj = self.obj('exclude', START + '.section .text.target,"ax"\n.globl target\ntarget:ret\n.section .note.custom,"e",@note\n.balign 4\n.long 4,8,1\n.asciz "abc"\n.quad target\n')
        for flavor in ['bald', 'ld.lld']:
            for partial in [False, True]:
                flags = ['--gc-sections', *(['-r', '-u', '_start'] if partial else [])]
                for image in self.images(flavor, [obj], flags):
                    self.assertEqual('target' in self.symbols(image), flavor == 'bald' and partial)


if __name__ == '__main__':
    unittest.main()
