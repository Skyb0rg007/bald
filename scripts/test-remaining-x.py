#!/usr/bin/env -S uv run --managed-python --script
"""Remaining X-series cases against GNU ld 2.44 and pinned LLD 23.

Usage: scripts/test-remaining-x.py target/release/bald
"""
import shutil
import struct
import unittest
from pathlib import Path
from script_support import load_script

base = load_script('test-cataloged-options.py', 'remaining_x_support')


class RemainingX(unittest.TestCase):
    setUp = base.CatalogedOptions.setUp
    run_tool = base.CatalogedOptions.run_tool
    obj = base.CatalogedOptions.obj
    elf_linkers = base.CatalogedOptions.elf_linkers
    read = base.CatalogedOptions.read

    def archive(self, name, source):
        obj = self.obj(name, source)
        self.run_tool(['ar', 'rcs', name + '.a', obj])
        return name + '.a'

    def execute(self, expected):
        self.assertEqual(self.run_tool([self.root / 'out'], success=False).returncode, expected)

    def pe_sections(self):
        data = (self.root / 'out').read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        start = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        result = []
        for at in range(start, start + 40 * count, 40):
            name = data[at:at + 8].rstrip(b'\0')
            size, rva, raw, offset = struct.unpack_from('<IIII', data, at + 8)
            chars = struct.unpack_from('<I', data, at + 36)[0]
            result.append((name, chars, data[offset:offset + min(size, raw)], rva))
        return result

    def test_X16_4_note_payloads_do_not_cover_progbits(self):
        note = self.obj('note', '.section .note.mix,"a",@note\n.long 4,4,7\n.asciz "TAG"\n.long 17\n')
        ordinary = self.obj('ordinary', '.section .note.mix,"a",@progbits\n.long 23\n')
        # Same object, same name, different types: assemble distinct names then
        # change the string-table spelling without altering either payload.
        both = self.obj('both', '.section .note.one,"a",@note\n.long 4,4,7\n.asciz "TAG"\n.long 17\n'
                        '.section .note.two,"a",@progbits\n.long 23\n')
        path = self.root / both
        path.write_bytes(path.read_bytes().replace(b'.note.one', b'.note.mix').replace(b'.note.two', b'.note.mix'))
        # Enough contributions to exercise the parallel chunk packer, including
        # its overflow name table. Other objects contain no global definitions.
        filler = self.obj('filler', ''.join(f'.section .filler{i},"a"\n.byte 0\n' for i in range(2200)))
        for lld, pair in enumerate(self.elf_linkers()):
            for partial in [False, True]:
                for inputs in [[note, ordinary], [ordinary, note], [both], [both] + [filler] * 5]:
                    expected = None
                    for linker in pair:
                        self.run_tool([linker, '-o', 'out', 'entry.o', *inputs, *(['-r'] if partial else [])])
                        rows = [line.split(']')[-1].split() for line in self.read('-SW').splitlines() if '.note.mix ' in line]
                        observed = sorted((row[1], int(row[4], 16)) for row in rows)
                        self.assertEqual(observed, [('PROGBITS', 24)] if lld else [('NOTE', 20), ('PROGBITS', 4)])
                        if expected is not None:
                            self.assertEqual(observed, expected)
                        expected = observed

    def test_X14_2_group_reconsiders_as_needed_dso(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper = self.archive('wrapper', '.text\n.globl wrapper\nwrapper: jmp value\n')
        value = self.obj('value', '.text\n.globl value\nvalue: mov $42,%eax\nret\n')
        self.run_tool([base.GNU, '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', value])
        for pair in self.elf_linkers():
            for linker in pair:
                for libraries in [['libvalue.so', wrapper], [wrapper, 'libvalue.so']]:
                    self.run_tool([linker, '-o', 'out', main, '--as-needed', '--start-group', *libraries,
                                   '--end-group', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
                    self.assertIn('libvalue.so', self.read('-dW'))
                    self.execute(42)
                # A later loose input is outside the group and cannot retain
                # an earlier as-needed DSO in GNU mode.
                result = self.run_tool([linker, '-o', 'out', '--as-needed', '--start-group', 'libvalue.so',
                                        '--end-group', main, wrapper], success=False)
                self.assertEqual(result.returncode == 0, str(linker).endswith('ld.lld'), result.stderr)

    def test_X14_2_preparsed_archive_members_keep_their_group_rank(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper = self.archive('large', '.text\n.globl wrapper\nwrapper: jmp value\n'
                               '.section .debug.padding,"",@progbits\n.space 8388608\n')
        value = self.obj('value', '.text\n.globl value\nvalue: mov $42,%eax\nret\n')
        self.run_tool([base.GNU, '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', value])
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', main, '--strip-debug', '--as-needed', '--start-group',
                           'libvalue.so', wrapper, '--end-group', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                           '-rpath', self.root])
            self.execute(42)

    def test_X14_2_later_dso_wins_before_an_earlier_group_dso_is_revisited(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper = self.archive('wrapper', '.text\n.globl wrapper\nwrapper: jmp value\n')
        for name, value in [('early', 99), ('late', 42)]:
            obj = self.obj(name, f'.text\n.globl value\nvalue: mov ${value},%eax\nret\n')
            self.run_tool([base.GNU, '-shared', '-soname', name + '.so', '-o', name + '.so', obj])
        for linker in [base.GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', main, '--as-needed', '--start-group', 'early.so', wrapper,
                           'late.so', '--end-group', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
            self.assertNotIn('early.so', self.read('-dW'))
            self.assertIn('late.so', self.read('-dW'))
            self.execute(42)

    def test_X14_2_weak_group_reference_does_not_retain_an_as_needed_dso(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper = self.archive('wrapper', '.text\n.globl wrapper\n.weak value\nwrapper: mov value@GOTPCREL(%rip),%rax\ntest %rax,%rax\nsetne %al\nmovzbl %al,%eax\nret\n')
        value = self.obj('value', '.text\n.globl value\nvalue: ret\n')
        self.run_tool([base.GNU, '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', value])
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-o', 'out', main, '--as-needed', '--start-group', 'libvalue.so', wrapper,
                               '--end-group', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
                self.assertNotIn('libvalue.so', self.read('-dW'))
                self.execute(0)

    def test_X14_2_needed_dso_can_extract_a_group_member(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        wrapper = self.archive('wrapper', '.text\n.globl wrapper\nwrapper: jmp value\n')
        support = self.archive('support', '.text\n.globl helper\nhelper: mov $23,%eax\nret\n')
        value = self.obj('value', '.text\n.globl value\nvalue: call helper@PLT\nadd $19,%eax\nret\n')
        self.run_tool([base.GNU, '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', value])
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-o', 'out', main, '--as-needed', '--start-group', 'libvalue.so',
                               wrapper, support, '--end-group', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
                self.execute(42)

    def test_X6_1_grouped_dso_shadows_earlier_archive(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call wrapper\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        earlier = self.archive('earlier', '.text\n.globl value\nvalue: mov $99,%eax\nret\n')
        wrapper = self.archive('wrapper', '.text\n.globl wrapper\nwrapper: jmp value\n')
        value = self.obj('value', '.text\n.globl value\nvalue: mov $42,%eax\nret\n')
        self.run_tool([base.GNU, '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', value])
        for linker in [base.GNU, self.root / 'bald']:
            for libraries in [[earlier, 'libvalue.so', wrapper], [earlier, wrapper, 'libvalue.so']]:
                for scripted in [False, True]:
                    (self.root / 'group.ld').write_text('GROUP ( ' + ' '.join(libraries) + ' )')
                    group = ['group.ld'] if scripted else ['--start-group', *libraries, '--end-group']
                    self.run_tool([linker, '-o', 'out', main, *group, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', self.root])
                    self.execute(42)



    def test_X3_3_pe_archives_follow_documented_lld_fixpoint(self):
        entry = self.obj('win', '.text\n.globl entry\nentry: ret\n', 'x86_64-windows-msvc')
        later = self.obj('later', '.data\n.quad value\n', 'x86_64-windows-msvc')
        for name, value in [('first', 42), ('second', 7)]:
            obj = self.obj(name, f'.text\n.globl value\nvalue: mov ${value},%eax\nret\n', 'x86_64-windows-msvc')
            self.run_tool(['ar', 'rcs', name + '.a', obj])
        for linker in [base.LLD, self.root / 'ld.lld', self.root / 'bald']:
            self.run_tool([linker, '-m', 'i386pep', '-e', 'entry', '--subsystem', 'console', '-o', 'out',
                           entry, 'first.a', later, 'second.a'])
            text = b''.join(payload for name, _, payload, _ in self.pe_sections() if name == b'.text')
            self.assertIn(b'\xb8\x2a\0\0\0\xc3', text)
        gnu = shutil.which('x86_64-w64-mingw32-ld')
        if gnu:
            self.run_tool([gnu, '-e', 'entry', '--subsystem', 'console', '-o', 'out',
                           entry, 'first.a', later, 'second.a'])
            text = b''.join(payload for name, _, payload, _ in self.pe_sections() if name == b'.text')
            self.assertIn(b'\xb8\x07\0\0\0\xc3', text)


if __name__ == '__main__':
    unittest.main()
