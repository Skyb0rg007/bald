#!/usr/bin/env python3
"""F1245: folded ARM code must not become synthetic duplicate unwind coverage."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from reference_lld import reference_lld

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


def entries(image):
    header = image.sections['.ARM.exidx']
    data = image.section_bytes(header)
    result = []
    for offset in range(0, len(data), 8):
        word, unwind = struct.unpack_from(image.endian + 'II', data, offset)
        place = header[3] + offset
        function = (place + (word & 0x3fffffff) - (word & 0x40000000)) & 0xffffffff
        extab = None if unwind == 1 or unwind & 0x80000000 else (
            place + 4 + (unwind & 0x3fffffff) - (unwind & 0x40000000)) & 0xffffffff
        result.append((function, unwind, extab))
    return result


class ArmIcf(Audit):
    def link(self, flavor, objects, flags=(), **kwargs):
        if kwargs.get('reference') and flavor == 'bald':
            output = self.root / kwargs.get('output', 'out')
            return self.tool(['arm-linux-gnueabihf-ld', *flags, *objects, '-o', output]), output
        return super().link(flavor, objects, flags, **kwargs)

    def source(self, thumb, schema, value=1):
        mode = '.syntax unified\n' + ('.thumb\n' if thumb else '.arm\n')
        functions = ''
        for name, number in [('first', value), ('same', value), ('other', 2), ('dead', 3)]:
            functions += (f'.section .text.{name},"ax",%progbits\n' + mode +
                          f'.globl {name}\n.type {name},%function\n' +
                          ('.thumb_func\n' if thumb else '') + name + ':\n.fnstart\n')
            functions += ('.cantunwind\n' if schema == 'cant' else
                          ('.personality unwind_personality\n' if schema == 'extab' else '') + '.save {r4,lr}\n')
            functions += f'push {{r4,lr}}\nmov r0,#{number}\npop {{r4,pc}}\n'
            if schema == 'extab':
                functions += '.handlerdata\n.word 0x12345678\n'
            functions += '.fnend\n'
        # The guest actually walks the table and performs upper-bound binary
        # search for each function, then calls the folded bodies. The independent
        # host reader below also checks each resolved unwind descriptor/extab.
        runtime = '''
.section .text.start,"ax",%progbits
.globl _start
.type _start,%function
START_MODE
_start:
.fnstart
.cantunwind
    ldr r4,=__exidx_start
    ldr r5,=__exidx_end
    mov r6,#0
1:  cmp r4,r5
    bhs 3f
    ldr r0,[r4]
    lsl r0,r0,#1
    asr r0,r0,#1
    add r0,r0,r4
    cmp r0,r6
    bls 9f
    mov r6,r0
    add r4,r4,#8
    b 1b
3:  ldr r4,=pointers
    mov r5,#3
    mov r6,#0
4:  ldr r8,[r4]
    mov r0,r8
    bl lookup
    cmp r0,#0
    beq 9f
    blx r8
    add r6,r6,r0
    add r4,r4,#4
    subs r5,r5,#1
    bne 4b
    cmp r6,#EXPECTED
    bne 9f
    mov r0,#42
    b 10f
9:  mov r0,#99
10: mov r7,#1
    svc #0
.fnend
.type lookup,%function
LOOKUP_MODE
lookup:
.fnstart
.cantunwind
    bic r0,r0,#1
    ldr r1,=__exidx_start
    ldr r2,=__exidx_end
    sub r2,r2,r1
    lsr r2,r2,#3
    mov r3,#0
5:  cmp r3,r2
    bhs 7f
    add r9,r3,r2
    lsr r9,r9,#1
    add r10,r1,r9,lsl #3
    ldr r11,[r10]
    lsl r11,r11,#1
    asr r11,r11,#1
    add r11,r11,r10
    cmp r0,r11
    blo 6f
    add r3,r9,#1
    b 5b
6:  mov r2,r9
    b 5b
7:  cmp r3,#0
    beq 8f
    sub r3,r3,#1
    add r0,r1,r3,lsl #3
    bx lr
8:  mov r0,#0
    bx lr
.fnend
.section .text.personality,"ax",%progbits
.globl __aeabi_unwind_cpp_pr0,unwind_personality
.type __aeabi_unwind_cpp_pr0,%function
PERSONALITY_MODE
__aeabi_unwind_cpp_pr0:
unwind_personality:
.fnstart
.cantunwind
    bx lr
.fnend
.data
.globl pointers
pointers: .word first,same,other
.section .note.GNU-stack,"",%progbits
'''.replace('EXPECTED', str(value * 2 + 2))
        for marker in ['START_MODE', 'LOOKUP_MODE', 'PERSONALITY_MODE']:
            runtime = runtime.replace(marker, '.thumb_func' if thumb else '')
        return functions + '.text\n' + mode + runtime

    def validate(self, path, schema, icf):
        image = Elf(path)
        table = entries(image)
        self.assertEqual([row[0] for row in table], sorted({row[0] for row in table}), (self.current_case, table))
        pointers = struct.unpack(image.endian + 'III', image.bytes_at(image.symbols()['pointers'][0], 12))
        if icf == 'all':
            self.assertEqual(pointers[0], pointers[1])
        descriptors = []
        for pointer in pointers:
            pc = pointer & ~1
            row = next(row for row in reversed(table) if row[0] <= pc)
            if schema == 'cant':
                self.assertEqual(row[1], 1)
                descriptors.append(('cant',))
            elif schema == 'inline':
                self.assertTrue(row[1] & 0x80000000)
                descriptors.append(('inline', row[1]))
            else:
                self.assertIsNotNone(row[2])
                words = image.bytes_at(row[2], 12)
                personality = struct.unpack_from(image.endian + 'I', words)[0]
                target = (row[2] + (personality & 0x3fffffff) - (personality & 0x40000000)) & 0xffffffff
                self.assertEqual(target & ~1, image.symbols()['unwind_personality'][0] & ~1)
                self.assertEqual(struct.unpack_from(image.endian + 'I', words, 8)[0], 0x12345678)
                descriptors.append(('extab', words[4:].hex()))
        self.assertEqual(self.tool(['qemu-arm-static', path]).returncode, 42)
        return descriptors

    def test_f1245_folded_arm_exidx_intervals_are_unique_and_searchable(self):
        for thumb in [False, True]:
            for schema in ['inline', 'cant', 'extab']:
                obj = self.obj('functions', self.source(thumb, schema), target='armv7-linux-gnueabihf')
                for merge in [[], ['--merge-exidx-entries'], ['--no-merge-exidx-entries']]:
                    for icf in ['none', 'safe', 'all']:
                        for gc in [False, True]:
                            for flavor in ['bald', 'ld.lld']:
                                self.current_case = (thumb, schema, merge, icf, gc, flavor)
                                flags = [*merge, '--icf=' + icf, '-e', '_start', '-u', 'pointers']
                                if gc:
                                    flags += ['--gc-sections']
                                # GNU has no ICF option; its ordinary behavior is
                                # checked separately. The GNU extension's folded
                                # descriptors use LLD's independently folded oracle.
                                reference_flavor = 'ld.lld' if icf != 'none' else flavor
                                reference_flags = [x for x in flags if not x.startswith('--icf=') and x != '--merge-exidx-entries'] if reference_flavor == 'bald' else flags
                                result, reference = self.link(reference_flavor, [obj], reference_flags, reference=True, output='reference')
                                self.assertEqual(result.returncode, 0, result.stderr.decode())
                                expected = self.validate(reference, schema, icf)
                                if REFERENCE_ONLY:
                                    continue
                                result, path = self.link(flavor, [obj], flags)
                                self.assertEqual(result.returncode, 0, result.stderr.decode())
                                self.assertEqual(self.validate(path, schema, icf), expected)
                                self.compare(flavor, [obj], flags)
                                _, route = self.compare(flavor, [obj], flags)
                                self.assertIn('null-link:', route)
                if not REFERENCE_ONLY:
                    flags = ['--icf=all', '--gc-sections', '--emit-relocs', '-e', '_start', '-u', 'pointers']
                    for value in [1, 3, 1]:
                        self.current_case = (thumb, schema, 'edit', value)
                        obj = self.obj('functions', self.source(thumb, schema, value), target='armv7-linux-gnueabihf')
                        self.compare('ld.lld', [obj], flags)
                        _, route = self.compare('ld.lld', [obj], flags)
                        self.assertIn('null-link:', route)
                        self.validate(self.root / 'out', schema, 'all')


if __name__ == '__main__':
    unittest.main()
