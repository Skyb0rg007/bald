#!/usr/bin/env python3
"""Far section aliases, real Clang HWASan globals, and legacy LLD GOT loads."""
from pathlib import Path
import struct
import sys
import unittest

from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')

ENTRY = '''.text
.globl _start
_start:mov alias@GOTPCREL(%rip),%rdi
movabs $alias,%rax
cmp %rax,%rdi
jne fail
mov $7,%edi
mov $60,%eax
syscall
fail:mov $99,%edi;mov $60,%eax;syscall
'''


def symbols(image):
    facts = elf(image)
    table = facts['sections']['.symtab'][1]
    strings = facts['sections']['.strtab'][1]
    answer = {}
    for offset in range(0, len(table), 24):
        name, _, _, section, value, _ = struct.unpack_from('<IBBHQQ', table, offset)
        if section:
            answer[strings[name:].split(b'\0', 1)[0].decode()] = value
    return answer


class GotReach(Audit):
    def instructions(self, image):
        facts = elf(image)
        address = symbols(image)['_start']
        for header, data in facts['sections'].values():
            if header[2] & 4 and header[3] <= address < header[3] + len(data):
                return data[address - header[3]:], address
        self.fail('entry is not in an executable section')

    def test_f1278_tagged_section_aliases_and_legacy_flavor_policy(self):
        for legacy in [False, True]:
            for offset in ['0', '0x700000000000000', '-0x90000000', '0']:
                source = ENTRY + '.data\n.globl data,alias\ndata:.quad 7\n.set alias,data+' + offset + '\n'
                assembly = self.root / 'alias.s'
                assembly.write_text(source)
                obj = self.root / 'alias.o'
                self.checked(['as', *(['-mrelax-relocations=no'] if legacy else []), assembly, '-o', obj])
                far = offset != '0'
                for flavor in ['bald', 'ld.lld']:
                    for no_relax in [False, True]:
                        flags = ['--emit-relocs', *(['--no-relax'] if no_relax else [])]
                        # GNU legacy may diagnose conversion; pinned LLD loses
                        # HWASan tag bits when it relaxes GOTPCRELX. Their
                        # unrelaxed outputs provide the correct address oracle.
                        oracle_flags = ['--emit-relocs', *(['--no-relax'] if no_relax or far else [])]
                        result, reference = self.link(flavor, [obj], oracle_flags, reference=True, output='reference')
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        self.assertEqual(self.tool([reference]).returncode, 7)
                        if REFERENCE_ONLY:
                            continue
                        for repeat in range(2):
                            image, route = self.compare(flavor, [obj], flags)
                            if repeat:
                                self.assertIn('null-link:', route)
                            self.assertEqual(self.tool([image]).returncode, 7)
                            code, address = self.instructions(image)
                            slot = far or no_relax or legacy and flavor == 'ld.lld'
                            self.assertEqual(code[:3], b'\x48\x8b\x3d' if slot else b'\x48\x8d\x3d', (legacy, offset, flavor, no_relax))
                            if slot:
                                got = address + 7 + struct.unpack_from('<i', code, 3)[0]
                                facts = elf(image)
                                found = False
                                for header, data in facts['sections'].values():
                                    if header[2] & 2 and header[3] <= got <= header[3] + len(data) - 8:
                                        self.assertEqual(struct.unpack_from('<Q', data, got - header[3])[0], symbols(image)['alias'])
                                        found = True
                                self.assertTrue(found)

    def test_f1278_local_alias_and_tiny_global_provider_both_keep_far_slots(self):
        for local in [False, True]:
            source = ENTRY + '.data\n' + ('' if local else '.globl alias\n') + '.set alias,.+0x700000000000000\n.quad 7\n'
            if local:
                objects = [self.obj('local', source)]
            else:
                # A NULL + one global object exercises compact static flags.
                objects = [self.obj('entry', ENTRY), self.obj('tiny', source[len(ENTRY):])]
            for flavor in ['bald', 'ld.lld']:
                result, reference = self.link(flavor, objects, ['--no-relax'], reference=True, output='reference')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(self.tool([reference]).returncode, 7)
                if not REFERENCE_ONLY:
                    for repeat in range(2):
                        image, route = self.compare(flavor, objects)
                        self.assertEqual(self.tool([image]).returncode, 7)
                        self.assertEqual(self.instructions(image)[0][:3], b'\x48\x8b\x3d')
                        if repeat:
                            self.assertIn('null-link:', route)

    def test_f1278_real_clang_hwasan_global_keeps_its_tagged_pointer(self):
        source = self.root / 'globals.c'
        for expected in [7, 9, 7]:
            source.write_text('int datum=' + str(expected) + ';\n')
            obj = self.root / 'globals.o'
            self.checked(['clang-18', '-fsanitize=hwaddress', '-fPIC', '-c', source, '-o', obj])
            entry = self.obj('entry', ENTRY.replace('alias', 'datum').replace('mov $7,%edi', '''movabs $0x00ffffffffffffff,%rax
and %rax,%rdi
mov (%rdi),%edi''') + '.globl __hwasan_init\n__hwasan_init:ret\n')
            for flavor in ['bald', 'ld.lld']:
                result, reference = self.link(flavor, [entry, obj], ['--no-relax'], reference=True, output='reference')
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(self.tool([reference]).returncode, expected)
                if REFERENCE_ONLY:
                    continue
                for repeat in range(2):
                    image, route = self.compare(flavor, [entry, obj])
                    self.assertGreater(symbols(image)['datum'], 1 << 48)
                    self.assertEqual(self.tool([image]).returncode, expected)
                    self.assertEqual(self.instructions(image)[0][:3], b'\x48\x8b\x3d')
                    if repeat:
                        self.assertIn('null-link:', route)


if __name__ == '__main__':
    unittest.main()
