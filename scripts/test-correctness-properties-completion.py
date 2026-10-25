#!/usr/bin/env python3
"""F59: selected-input property aggregation, partial links and forced features."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


def note(kind, bits, elf32=False):
    if elf32:
        return f'.section .note.gnu.property,"a",@note\n.p2align 2\n.long 4,12,5\n.asciz "GNU"\n.long {kind},4,{bits}\n'
    return f'.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long {kind},4,{bits},0\n'


def properties(path):
    image = elf(path)
    data = image['sections'].get('.note.gnu.property', (None, b''))[1]
    result = {}
    at = 0
    while at < len(data):
        names, size, kind = struct.unpack_from('<III', data, at)
        assert names == 4 and kind == 5 and data[at+12:at+16] == b'GNU\0'
        end = at+16+size
        at += 16
        while at < end:
            key, length = struct.unpack_from('<II', data, at)
            assert length == 4
            result[key] = struct.unpack_from('<I', data, at+8)[0]
            align=image['bits']//8
            at = (at+8+length+align-1) & -align
        assert at == end
    return result


class Completion(Audit):
    def test_f59_selected_gc_archive_partial_and_forced_features(self):
        for arch, kind, forced in [('x86_64', 0xc0000002, 'ibt'), ('i686', 0xc0000002, 'ibt'), ('aarch64', 0xc0000000, 'force-bti')]:
            target = arch+'-linux-gnu'
            main = self.obj('main', '.text\n.globl _start\n_start:ret\n'+note(kind, 1, arch=='i686'), target)
            for bits in [None, 1, 3, 'duplicate', None]:
                member = self.obj('member', '.section .text.dead,"ax"\n.globl unused\nunused:ret\n'+('' if bits is None else note(kind, 1, arch=='i686')+note(kind, 3, arch=='i686') if bits=='duplicate' else note(kind, bits, arch=='i686')), target)
                archive = self.root/'member.a'
                self.checked(['llvm-ar','rcs',archive,member])
                for flavor in (['bald','ld.lld'] if arch != 'aarch64' else ['ld.lld']):
                    for selected in [False, True]:
                        for force in [False, True]:
                            flags = (['-m','elf_i386'] if arch=='i686' else [])+['--gc-sections'] + (['-z','force-ibt' if arch!='aarch64' and flavor=='ld.lld' else forced] if force else [])
                            inputs = [main, member if selected else archive]
                            result, ref = self.link(flavor, inputs, flags, reference=True, output='ref')
                            self.assertEqual(result.returncode,0,result.stderr)
                            out, _ = self.compare(flavor, inputs, flags)
                            self.assertEqual(properties(out),properties(ref),(arch,bits,selected,force,flavor))
                            self.assertEqual(properties(out).get(kind,0)&1, int(force or not selected or bits is not None))
                            self.assertNotIn('.text.dead',elf(out)['sections'])
                            for reference in [True,False]:
                                r, partial = self.link(flavor, inputs, ['-r']+(['-m','elf_i386'] if arch=='i686' else []), reference=reference,output='part'+str(reference))
                                self.assertEqual(r.returncode,0,r.stderr)
                                r, final = self.link(flavor,[partial], flags,reference=reference,output='final'+str(reference))
                                self.assertEqual(r.returncode,0,r.stderr)
                            self.assertEqual(properties(self.root/'finalFalse'),properties(self.root/'finalTrue'))


    def test_f59_missing_note_reports_and_plt_landing(self):
        for arch, kind, force, report, feature in [
            ('x86_64',0xc0000002,'ibt','cet-report=warning','IBT'),
            ('aarch64',0xc0000000,'force-bti','bti-report=warning','BTI')]:
            target=arch+'-linux-gnu'
            call='call foo@PLT' if arch=='x86_64' else 'bl foo'
            main=self.obj('main',f'.text\n.globl _start\n_start:{call}\nret\n'+note(kind,1),target)
            lib=self.obj('lib','.text\n.globl foo\n.type foo,@function\nfoo:ret\n'+note(kind,1),target)
            missing=self.obj('missing','.data\n.long 42\n',target)
            self.checked(['llvm-ar','rcs',self.root/'missing.a',missing])
            for flavor in (['bald','ld.lld'] if arch=='x86_64' else ['ld.lld']):
                r,so=self.link(flavor,[lib],['-shared'],output='lib.so')
                self.assertEqual(r.returncode,0,r.stderr)
                for selected in [False,True]:
                    inputs=[main,so,missing if selected else self.root/'missing.a']
                    flags=['--gc-sections','-z','force-ibt' if arch=='x86_64' and flavor=='ld.lld' else force,'-z',report]
                    r,ref=self.link(flavor,inputs,flags,reference=True,output='ref')
                    self.assertEqual(r.returncode,0,r.stderr)
                    out,log=self.compare(flavor,inputs,flags)
                    self.assertEqual(properties(out),properties(ref))
                    # The forced output bit does not imply every input has it.
                    # GNU suppresses reports of forced x86 features; LLD doesn't.
                    expected=selected and not (arch=='x86_64' and flavor=='bald')
                    self.assertEqual('missing.o' in log and feature in log,expected,log)
                    for image in [out,ref]:
                        sections=elf(image)['sections']
                        if arch=='aarch64':
                            self.assertEqual(sections['.plt'][1][:4],bytes.fromhex('5f2403d5'))
                        else:
                            self.assertTrue(any(bytes.fromhex('f30f1efa') in data for name,(_,data) in sections.items() if name.startswith('.plt')))


if __name__=='__main__':unittest.main()
