#!/usr/bin/env python3
"""F649: authenticated pointers, GOT and TLSDESC records and real PAC execution.

Uses LLVM23 assembly and pinned LLD for implemented reference routes. The
runtime carrier consumes standard PAuthABI relocations and executes all four
PAC keys, address diversity, GOT, IFUNC and TLS under qemu's max CPU.
"""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_completion_support import elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--clang', default='clang')
parser.add_argument('--qemu', default='qemu-aarch64-static')
ARGS, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]
ARGS.bald = ARGS.bald.resolve()


def symbols(image):
    result = {}
    for table, strings in [('.symtab', '.strtab'), ('.dynsym', '.dynstr')]:
        if table not in image['sections']:
            continue
        _, names = image['sections'][strings]
        _, rows = image['sections'][table]
        for at in range(0, len(rows), 24):
            name, info, _, section, value, size = struct.unpack_from(image['endian'] + 'IBBHQQ', rows, at)
            if section:
                name = names[name:].split(b'\0', 1)[0].decode()
                result[name] = (value, size, info & 15)
    return result


def at_address(image, address, size=8):
    for header, data in image['sections'].values():
        offset = address - header[3]
        if 0 <= offset and offset + size <= len(data):
            return data[offset:offset + size]
    raise AssertionError(f'unmapped address {address:#x}')


def records(image):
    result = []
    section = image['sections'].get('.rela.dyn')
    if section:
        result.extend(struct.iter_unpack(image['endian'] + 'QQq', section[1]))
    section = image['sections'].get('.relr.auth.dyn')
    if section:
        base = 0
        for (word,) in struct.iter_unpack(image['endian'] + 'Q', section[1]):
            addresses = []
            if word & 1:
                addresses = [base + bit * 8 for bit in range(63) if word >> (bit + 1) & 1]
                base += 63 * 8
            else:
                addresses = [word]
                base = word + 8
            for address in addresses:
                value = struct.unpack(image['endian'] + 'Q', at_address(image, address))[0] & 0xffffffff
                result.append((address, 1041, value if value < 1 << 31 else value - (1 << 32)))
    return result


def adr(word, place, page=False):
    value = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
    if value & (1 << 20):
        value -= 1 << 21
    return (place & ~4095) + (value << 12) if page else place + value


GOT_SOURCE = '''.arch armv8.3-a
.text
.globl _start
_start:
 adrp x8, :got_auth:data
 add x8, x8, :got_auth_lo12:data
 adrp x9, :got_auth:func
 ldr x0, [x9, :got_auth_lo12:func]
 ldr x10, :got_auth:data
 adr x11, :got_auth:func
 adrp x0, :tlsdesc_auth:tls
 ldr x1, [x0, :tlsdesc_auth_lo12:tls]
 add x0, x0, :tlsdesc_auth_lo12:tls
 blraa x1, x0
 ret
.globl func
.type func,@function
func: ret
.data
.p2align 3
.globl data
data: .quad 42
.section .tdata,"awT",@progbits
.p2align 3
.globl tls
.type tls,@tls_object
tls: .word 77
'''


class PAuthRelocations(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-pauth-relocs-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / 'ld.lld'
        self.binary.symlink_to(ARGS.bald)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, command):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=self.env,
                                capture_output=True, timeout=120)
        self.assertNotIn(b'panicked at', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        return result

    def obj(self, source, big=False, name='input'):
        path = self.root / f'{name}.s'
        path.write_text(source)
        result = self.tool([ARGS.clang, '--target=aarch64_be-linux-gnu' if big else
                            '--target=aarch64-linux-gnu', '-c', path, '-o', path.with_suffix('.o')])
        self.assertEqual(result.returncode, 0, result.stderr)
        return path.with_suffix('.o')

    def link(self, obj, flags=(), reference=False):
        output = self.root / ('ref' if reference else 'own')
        output.unlink(missing_ok=True)
        command = [reference_lld('ld.lld') if reference else self.binary]
        if not reference:
            command += ['--no-fork', '--threads=1']
        result = self.tool([*command, obj, *flags, '-o', output])
        return result, output

    def good(self, obj, flags=(), reference=False):
        result, output = self.link(obj, flags, reference)
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def test_pointer_schemas_keys_diversity_and_addends(self):
        source = '.text\n.globl _start\n_start:ret\n.data\n.p2align 3\nlocal:.quad 7,8\n'
        expected = []
        for key, name in enumerate(['ia', 'ib', 'da', 'db']):
            for diverse in [False, True]:
                for discriminator in [0, 65535]:
                    index = len(expected)
                    addend = 5 if index & 1 else -3
                    source += (f'.globl p{index}\np{index}:.quad local{addend:+d}'
                               f'@AUTH({name},{discriminator}{",addr" if diverse else ""})\n')
                    expected.append((key << 60 | int(diverse) << 63 | discriminator << 32, addend))
        for big in [False, True]:
            obj = self.obj(source, big)
            for flags in [[], ['-static'], ['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr']]:
                for reference in [True, False]:
                    # LLVM23 writes the packed 32-bit addend into the first
                    # four bytes even for BE, corrupting the schema half.
                    # Compare BE signing records in its valid RELA modes.
                    if big and reference and '--pack-dyn-relocs=relr' in flags:
                        continue
                    with self.subTest(big=big, flags=flags, reference=reference):
                        image = elf(self.good(obj, flags, reference))
                        names = symbols(image)
                        relocs = {address: (info & 0xffffffff, addend) for address, info, addend in records(image)}
                        self.assertEqual(len(relocs), len(expected))
                        for i, (schema, addend) in enumerate(expected):
                            address = names[f'p{i}'][0]
                            self.assertEqual(relocs[address], (1041, names['local'][0] + addend))
                            word = struct.unpack(image['endian'] + 'Q', at_address(image, address))[0]
                            self.assertEqual(word >> 32, schema >> 32)

    def test_got_tls_records_schemas_and_instruction_targets(self):
        for big in [False, True]:
            obj = self.obj(GOT_SOURCE, big)
            for flags in [[], ['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr']]:
                for reference in [True, False]:
                    with self.subTest(big=big, flags=flags, reference=reference):
                        image = elf(self.good(obj, flags, reference))
                        rows = records(image)
                        self.assertEqual(sorted(info & 0xffffffff for _, info, _ in rows),
                                         [1042, 1042, 1043] if '-shared' in flags else [1041, 1041, 1043])
                        names = symbols(image)
                        start = names['_start'][0]
                        insns = struct.unpack('<11I', at_address(image, start, 44))
                        data_slot = adr(insns[0], start, True) + ((insns[1] >> 10) & 4095)
                        func_slot = adr(insns[2], start + 8, True) + (((insns[3] >> 10) & 4095) << 3)
                        literal = (insns[4] >> 5) & 0x7ffff
                        if literal & (1 << 18): literal -= 1 << 19
                        self.assertEqual(start + 16 + (literal << 2), data_slot)
                        self.assertEqual(adr(insns[5], start + 20), func_slot)
                        descriptor = adr(insns[6], start + 24, True) + ((insns[8] >> 10) & 4095)
                        self.assertEqual(adr(insns[6], start + 24, True) + (((insns[7] >> 10) & 4095) << 3), descriptor)
                        for address, schema in [(data_slot, 0xa000000000000000), (func_slot, 0x8000000000000000),
                                                (descriptor, 0x8000000000000000), (descriptor + 8, 0xa000000000000000)]:
                            self.assertEqual(struct.unpack(image['endian'] + 'Q', at_address(image, address))[0] >> 32, schema >> 32)
                        self.assertEqual(insns[9], 0xd73f0820)  # blraa x1,x0 is never rewritten.

    def test_all_published_instruction_forms_including_new_tls_call(self):
        # LLVM23 does not name several published PAuthABI forms. Start with
        # same-width named relocations, then set their ABI relocation codes.
        kinds = [*range(581, 588), 589, 592, 598]
        source = GOT_SOURCE + '\n.text\n.globl rare\nrare:\n'
        for kind in kinds:
            if kind == 598:
                source += '.reloc ., R_AARCH64_AUTH_TLSDESC_ADD_LO12, tls\n.inst 0xd73f0820\n'
            else:
                instruction = (0xf9400210 if kind in [589, 592] else
                               0xf2800010 if kind in [582, 584, 586] else 0xd2800010)
                source += f'.reloc ., R_AARCH64_AUTH_GOT_LD_PREL19, func\n.inst {instruction:#x}\n'
        for big in [False, True]:
            obj = self.obj(source, big)
            image = elf(obj)
            start = symbols(image)['rare'][0]
            header, relas = image['sections']['.rela.text']
            data = bytearray(obj.read_bytes())
            for index in range(0, len(relas), 24):
                offset, info, _ = struct.unpack_from(image['endian'] + 'QQq', relas, index)
                if offset >= start:
                    kind = kinds[(offset - start) // 4]
                    struct.pack_into(image['endian'] + 'Q', data, header[4] + index + 8,
                                     (info & ~0xffffffff) | kind)
            obj.write_bytes(data)
            image = elf(self.good(obj, ['-shared']))
            rows = records(image)
            func_slot = next(address for address, info, _ in rows if
                             info & 0xffffffff == 1042 and
                             struct.unpack(image['endian'] + 'Q', at_address(image, address))[0] == 1 << 63)
            got = image['sections']['.got'][0][3]
            offset = func_slot - got
            words = struct.unpack('<10I', at_address(image, symbols(image)['rare'][0], 40))
            for index, kind in enumerate(kinds):
                word = words[index]
                if kind <= 587:
                    shift = 48 if kind == 587 else ((kind - 581) // 2) * 16
                    self.assertEqual((word >> 5) & 0xffff, (offset >> shift) & 0xffff)
                elif kind in [589, 592]:
                    base = got if kind == 589 else got & ~4095
                    self.assertEqual((word >> 10) & 4095, (func_slot - base) >> 3)
                else:
                    self.assertEqual(word, 0xd73f0820)

    def test_packed_bitmap_and_large_or_unaligned_rela_fallback(self):
        source = '.text\n.globl _start\n_start: adrp x0, pointers\nret\n'
        source += '.data\n.p2align 3\nlocal:.quad 1234\n.globl pointers\npointers:\n'
        for index in range(130):
            source += f'p{index}:.quad local{index - 65:+d}@AUTH(db,65535,addr)\n'
        source += 'negative:.quad local-0x80000000@AUTH(ib,42)\n'
        source += 'overflow:.quad high@AUTH(da,7,addr)\n'
        source += '.byte 0\nunaligned:.quad local@AUTH(ia,1)\n'
        source += '.section .high,"aw",@nobits\nhigh:.zero 8\n'
        source += '.section .dead,"aw",@progbits\n.quad missing@AUTH(ia,0)\n'
        for big in [False, True]:
            obj = self.obj(source, big)
            for reference in ([True, False] if not big else [False]):
                for threads in [1, 4]:
                    flags = ['-pie', '--pack-dyn-relocs=relr', '--gc-sections',
                             '--section-start=.high=0x90000000', '--section-start=.data=0x410000']
                    if not reference: flags += [f'--threads={threads}']
                    image = elf(self.good(obj, flags, reference))
                    names = symbols(image)
                    header, data = image['sections']['.relr.auth.dyn']
                    self.assertEqual(header[1], 0x70000004)
                    self.assertEqual(header[9], 8)
                    self.assertLess(len(data), 130 * 8)
                    self.assertTrue(any(word & 1 for (word,) in struct.iter_unpack(image['endian'] + 'Q', data)))
                    dynamic = dict(struct.iter_unpack(image['endian'] + 'qQ', image['sections']['.dynamic'][1]))
                    self.assertEqual(dynamic[0x70000012], header[3])
                    self.assertEqual(dynamic[0x70000011], len(data))
                    self.assertEqual(dynamic[0x70000013], 8)
                    relas = list(struct.iter_unpack(image['endian'] + 'QQq', image['sections']['.rela.dyn'][1]))
                    self.assertEqual({address for address, _, _ in relas},
                                     {names['overflow'][0], names['unaligned'][0]})
                    normalized = {address: (info & 0xffffffff, addend) for address, info, addend in records(image)}
                    for index in range(130):
                        self.assertEqual(normalized[names[f'p{index}'][0]],
                                         (1041, names['local'][0] + index - 65))
                    self.assertEqual(normalized[names['negative'][0]], (1041, names['local'][0] - 0x80000000))
                    self.assertEqual(normalized[names['overflow'][0]], (1041, 0x90000000))
                    self.assertNotIn('.dead', image['sections'])

    def test_packed_addend_overflow_after_resizing_falls_back_monotonically(self):
        source = '.text\n.globl _start\n_start:ret\n.data\n.p2align 3\n'
        source += 'pointer:.quad target@AUTH(db,42,addr)\n'
        source += '.section .target,"aw",@progbits\ntarget:.quad 1\n'
        obj = self.obj(source)
        script = self.root / 'boundary.t'
        script.write_text('''SECTIONS { . = 0x400000; .text : { *(.text) }
.data : { *(.data) }
.relr.auth.dyn : { *(.relr.auth.dyn) }
.rela.dyn : { *(.rela.dyn) }
.target 0x7ffffff8 + SIZEOF(.relr.auth.dyn) : { *(.target) } }''')
        image = elf(self.good(obj, ['-pie', '--pack-dyn-relocs=relr', '-T', script]))
        names = symbols(image)
        # Fallback removes the packed table; SIZEOF in the user's expression
        # observes its final size, rather than obsolete eight-byte padding.
        packed_section = image['sections'].get('.relr.auth.dyn')
        packed_size = packed_section[0][5] if packed_section else 0
        target = 0x7ffffff8 + packed_size
        self.assertEqual(names['target'][0], target)
        self.assertIsNone(packed_section)
        dynamic = dict(struct.iter_unpack('<qQ', image['sections']['.dynamic'][1]))
        for tag in [0x70000011, 0x70000012, 0x70000013]:
            self.assertNotIn(tag, dynamic)
        rows = list(struct.iter_unpack('<QQq', image['sections']['.rela.dyn'][1]))
        self.assertEqual(rows, [(names['pointer'][0], 1041, target)])
        schema = struct.unpack('<Q', at_address(image, names['pointer'][0]))[0]
        self.assertEqual(schema, 0xb000002a00000000)

    def test_preemptible_and_undefined_weak_contracts_match_reference(self):
        source = GOT_SOURCE + '''
.weak weakdata, weakfunc, weaktls
.type weakfunc,@function
.type weaktls,@tls_object
.text
adrp x12,:got_auth:weakfunc
ldr x12,[x12,:got_auth_lo12:weakfunc]
adrp x0,:tlsdesc_auth:weaktls
ldr x1,[x0,:tlsdesc_auth_lo12:weaktls]
add x0,x0,:tlsdesc_auth_lo12:weaktls
.data
.p2align 3
.globl strong_pointer, weak_pointer
strong_pointer:.quad data+9@AUTH(da,42,addr)
weak_pointer:.quad weakdata+7@AUTH(db,65535,addr)
'''
        for big in [False, True]:
            obj = self.obj(source, big)
            for flags in [[], ['-static'], ['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr'],
                          ['-pie', '-z', 'dynamic-undefined-weak']]:
                dynamic_weak = '-shared' in flags or 'dynamic-undefined-weak' in flags
                signatures = []
                for reference in [True, False]:
                    with self.subTest(big=big, flags=flags, reference=reference):
                        image = elf(self.good(obj, [flag for flag in flags if not (big and reference and flag == "--pack-dyn-relocs=relr")], reference))
                        dynnames = {}
                        _, strings = image['sections'].get('.dynstr', (None, b''))
                        _, rows = image['sections'].get('.dynsym', (None, b''))
                        for index, (name, *_) in enumerate(struct.iter_unpack(image['endian'] + 'IBBHQQ', rows)):
                            dynnames[index] = strings[name:].split(b'\0', 1)[0].decode()
                        names = symbols(image)
                        if '-shared' in flags:
                            signing_rows = records(image)
                            self.assertEqual({dynnames[info >> 32] for _, info, _ in signing_rows
                                              if info & 0xffffffff == 1042}, {'data', 'func', 'weakfunc'})
                            self.assertEqual({dynnames[info >> 32] for _, info, _ in signing_rows
                                              if info & 0xffffffff == 1043}, {'tls', 'weaktls'})
                            for address, info, addend in signing_rows:
                                name = dynnames.get(info >> 32)
                                if info & 0xffffffff in [1042, 1043]:
                                    self.assertEqual(addend, 0)
                                    expected_schema = 0xa0000000 if name == 'data' else 0x80000000
                                    self.assertEqual(struct.unpack(image['endian'] + 'Q',
                                        at_address(image, address))[0] >> 32, expected_schema)
                        normalized = []
                        for address, info, addend in records(image):
                            schema = struct.unpack(image['endian'] + 'Q', at_address(image, address))[0] >> 32
                            if address in [names['strong_pointer'][0], names['weak_pointer'][0]]:
                                field = 'strong' if address == names['strong_pointer'][0] else 'weak'
                                if field == 'strong' and info & 0xffffffff == 1041:
                                    addend -= names['data'][0]
                                normalized.append((field, info & 0xffffffff, dynnames.get(info >> 32, ''), addend, schema))
                        if not reference and not dynamic_weak:
                            # Arm PR391 and merged LLVM PR194636 clarify that
                            # nonpreemptible weak data preserves unsigned A.
                            self.assertEqual(struct.unpack(image['endian'] + 'Q',
                                at_address(image, names['weak_pointer'][0]))[0], 7)
                            self.assertNotIn(names['weak_pointer'][0],
                                             [address for address, _, _ in records(image)])
                        signatures.append(sorted(normalized))
                if dynamic_weak:
                    self.assertEqual(signatures[0], signatures[1], (big, flags, signatures))
                else:
                    expected = [('strong', 1041, '', 9, 0xa000002a)]
                    self.assertEqual(signatures[1], expected, (big, flags, signatures))
                    # Pinned LLD23 incorrectly signs the unbound weak symbol's
                    # addend7; retain that oracle limitation explicitly.
                    self.assertEqual(signatures[0],
                                     [*expected, ('weak', 1041, '', 7, 0xb000ffff)])

    def test_script_function_alias_uses_instruction_key_schema(self):
        source = '''.text
.globl _start
_start:
 adrp x0,:got_auth:alias
 ldr x0,[x0,:got_auth_lo12:alias]
 ret
.globl function
.type function,@function
function:ret
'''
        script = self.root / 'function-alias.t'
        script.write_text('alias = function; SECTIONS {} INSERT AFTER .text;')
        for big in [False, True]:
            obj = self.obj(source, big)
            for flags in [[], ['-pie'], ['-shared'], ['-shared', '-Bsymbolic']]:
                for reference in [True, False]:
                    image = elf(self.good(obj, [*flags, '-T', script], reference))
                    rows = records(image)
                    self.assertEqual(len(rows), 1)
                    address, info, addend = rows[0]
                    self.assertIn(info & 0xffffffff, [1041, 1042])
                    self.assertEqual(struct.unpack(image['endian'] + 'Q', at_address(image, address))[0],
                                     0x8000000000000000)
                    if info & 0xffffffff == 1041:
                        self.assertEqual(addend, symbols(image)['function'][0])

    def test_fixed_absolute_signing_never_acquires_load_bias(self):
        source = '''.text
.globl _start
_start:
 adrp x0,:got_auth:absolute
 ldr x0,[x0,:got_auth_lo12:absolute]
 ret
.hidden absolute
.data
.p2align 3
.globl pointer
pointer:.quad absolute+7@AUTH(da,42,addr)
'''
        for big in [False, True]:
            for definition in ['--defsym', 'object', 'script']:
                extra = []
                text = source
                if definition == '--defsym': extra = ['--defsym=absolute=4660']
                elif definition == 'object': pass
                else:
                    script = self.root / 'absolute.t'
                    script.write_text('absolute = ABSOLUTE(4660); SECTIONS {} INSERT AFTER .data;')
                    extra = ['-T', script]
                obj = self.obj(text, big)
                if definition == 'object':
                    # Avoid LLVM assembler folding an absolute GOT operand
                    # before the linker allocates that operand's slot.
                    image = elf(obj)
                    header, rows = image['sections']['.symtab']
                    strings = image['sections']['.strtab'][1]
                    data = bytearray(obj.read_bytes())
                    for at in range(0, len(rows), 24):
                        name = struct.unpack_from(image['endian'] + 'I', rows, at)[0]
                        if strings[name:].split(b'\0', 1)[0] == b'absolute':
                            struct.pack_into(image['endian'] + 'H', data, header[4] + at + 6, 0xfff1)
                            struct.pack_into(image['endian'] + 'Q', data, header[4] + at + 8, 4660)
                    obj.write_bytes(data)
                for flags in [['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr'], ['-pie', '-s']]:
                    image = elf(self.good(obj, [*flags, *extra]))
                    rows = records(image)
                    self.assertEqual(sorted((info, addend) for _, info, addend in rows),
                                     [(580, 4660), (580, 4667)], (big, definition, flags))
                    self.assertNotIn('.relr.auth.dyn', image['sections'])

    def test_symbol_zero_literal_is_a_fixed_absolute_signing_target(self):
        source = '''.text
.globl _start
_start:ret
.data
.p2align 3
.globl literal
literal:
.reloc ., R_AARCH64_AUTH_ABS64, 4660
.quad 0xa000002a00000000
'''
        for big in [False, True]:
            obj = self.obj(source, big)
            for flags in [[], ['-pie'], ['-shared'], ['-pie', '--pack-dyn-relocs=relr']]:
                image = elf(self.good(obj, flags))
                address = symbols(image)['literal'][0]
                self.assertEqual(records(image), [(address, 580, 4660)])
                self.assertEqual(struct.unpack(image['endian'] + 'Q', at_address(image, address))[0],
                                 0xa000002a00000000)

    def test_statically_unresolved_weak_readonly_addends_do_not_need_textrel(self):
        for hidden in [False, True]:
            source = '.text\n.globl _start\n_start:ret\n.weak missing\n'
            if hidden: source += '.hidden missing\n'
            source += '.section .rodata,"a",@progbits\n.p2align 3\n'
            for addend in [0, 7, 37]:
                source += f'.globl p{addend}\np{addend}:.quad missing+{addend}@AUTH(db,65535,addr)\n'
            for big in [False, True]:
                obj = self.obj(source, big)
                for flags in [[], ['-pie'], ['-shared', '-z', 'nodynamic-undefined-weak'],
                              ['-pie', '--pack-dyn-relocs=relr']]:
                    image = elf(self.good(obj, [*flags, '-z', 'text']))
                    self.assertEqual(records(image), [])
                    names = symbols(image)
                    for addend in [0, 7, 37]:
                        value = struct.unpack(image['endian'] + 'Q', at_address(image, names[f'p{addend}'][0]))[0]
                        # Unresolved nonpreemptible weak data retains unsigned A.
                        self.assertEqual(value, addend)
                    dynamic = image['sections'].get('.dynamic')
                    if dynamic:
                        entries = dict(struct.iter_unpack(image['endian'] + 'qQ', dynamic[1]))
                        self.assertNotIn(22, entries)
                        self.assertEqual(entries.get(30, 0) & 4, 0)

    def test_signing_readonly_words_respects_z_text_and_dynamic_flags(self):
        source = '.text\n.globl _start\n_start:ret\n.section .rodata,"a",@progbits\n'
        source += '.p2align 3\npointer:.quad _start@AUTH(ia,1,addr)\n'
        obj = self.obj(source)
        for reference in [True, False]:
            result, _ = self.link(obj, ['-pie', '-z', 'text'], reference)
            self.assertEqual(result.returncode, 1, result.stderr)
            image = elf(self.good(obj, ['-pie', '-z', 'notext'], reference))
            dynamic = dict(struct.iter_unpack(image['endian'] + 'qQ', image['sections']['.dynamic'][1]))
            self.assertIn(22, dynamic)  # DT_TEXTREL
            self.assertTrue(dynamic[30] & 4)  # DF_TEXTREL

    def test_nonzero_instruction_addends_address_the_requested_slot_offset(self):
        source = GOT_SOURCE
        for modifier in ['got_auth', 'got_auth_lo12', 'tlsdesc_auth', 'tlsdesc_auth_lo12']:
            for symbol in ['data', 'func', 'tls']:
                source = source.replace(f':{modifier}:{symbol}', f':{modifier}:{symbol}+8')
        obj = self.obj(source)
        for reference in [True, False]:
            image = elf(self.good(obj, ['-shared'], reference))
            rows = records(image)
            slots = {info >> 32: address for address, info, _ in rows if info & 0xffffffff == 1042}
            names = symbols(image)
            start = names['_start'][0]
            insns = struct.unpack('<11I', at_address(image, start, 44))
            data_slot = adr(insns[0], start, True) + ((insns[1] >> 10) & 4095)
            func_slot = adr(insns[2], start + 8, True) + (((insns[3] >> 10) & 4095) << 3)
            self.assertEqual(sorted([data_slot - 8, func_slot - 8]), sorted(slots.values()))
            literal = (insns[4] >> 5) & 0x7ffff
            if literal & (1 << 18): literal -= 1 << 19
            self.assertEqual(start + 16 + (literal << 2), data_slot)
            self.assertEqual(adr(insns[5], start + 20), func_slot)
            descriptor = next(address for address, info, _ in rows if info & 0xffffffff == 1043)
            self.assertEqual(adr(insns[6], start + 24, True) + ((insns[8] >> 10) & 4095), descriptor + 8)
            self.assertEqual(adr(insns[6], start + 24, True) + (((insns[7] >> 10) & 4095) << 3), descriptor + 8)

    def test_schema_reserved_bits_are_preserved_by_a_consumer(self):
        # PAuthABI requires producers to clear reserved bits, but expressly
        # forbids consumers from assuming that future schema bits are zero.
        source = '.text\n.globl _start\n_start: ret\n.data\n.p2align 3\nlocal:.quad 1\n'
        source += '.globl pointer\npointer: .quad local@AUTH(db,65535,addr)\n'
        obj = self.obj(source)
        image = elf(obj)
        header, _ = image['sections']['.data']
        data = bytearray(obj.read_bytes())
        schema = 0xffff_ffff_0000_0000
        struct.pack_into('<Q', data, header[4] + 8, schema)
        obj.write_bytes(data)
        for reference in [True, False]:
            image = elf(self.good(obj, ['-pie'], reference))
            address = symbols(image)['pointer'][0]
            self.assertEqual(struct.unpack('<Q', at_address(image, address))[0], schema)

    def test_partial_link_preserves_authenticated_fields_and_relocations(self):
        for big in [False, True]:
            obj = self.obj(GOT_SOURCE, big)
            for reference in [True, False]:
                partial = self.good(obj, ['-r'], reference)
                saved = self.root / 'partial.o'
                partial.rename(saved)
                image = elf(saved)
                types = sorted(info & 0xffffffff for _, info, _ in
                               struct.iter_unpack(image['endian'] + 'QQq', image['sections']['.rela.text'][1]))
                self.assertEqual(types, [588, 590, 590, 591, 593, 594, 595, 596, 597])
                image = elf(self.good(saved, ['-shared'], reference))
                self.assertEqual(sorted(info & 0xffffffff for _, info, _ in records(image)), [1042, 1042, 1043])

    def test_mixed_signed_and_unsigned_slots_remain_independent(self):
        for tls in [False, True]:
            # Use the complete ordinary descriptor sequence so it may either
            # retain its unsigned descriptor or take the executable TLS relaxation.
            suffix = ('\n.text\n.globl plain_use\nplain_use:\n'
                      + ('adrp x0,:tlsdesc:tls\nldr x1,[x0,:tlsdesc_lo12:tls]\n'
                         'add x0,x0,:tlsdesc_lo12:tls\n.tlsdesccall tls\nblr x1\n' if tls else
                         'adrp x12,:got:data\nldr x12,[x12,:got_lo12:data]\n'))
            obj = self.obj(GOT_SOURCE + suffix)
            for flags in [[], ['-pie'], ['-shared']]:
                # Pinned LLD23 conflates these slot kinds and rejects the mix.
                # bald supports it by allocating separate signed/unsigned keys.
                result, output = self.link(obj, flags, reference=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b'both AUTH and non-AUTH', result.stderr)
                self.assertFalse(output.exists())
                image = elf(self.good(obj, flags))
                rows = records(image)
                word = lambda address: struct.unpack(image['endian'] + 'Q',
                                                     at_address(image, address))[0]
                auth_addresses = [row for row in rows if row[1] & 0xffffffff in (1041, 1042)]
                self.assertEqual(sorted(word(address) >> 60 for address, _, _ in auth_addresses),
                                 [8, 10])
                descriptor = next(row for row in rows if row[1] & 0xffffffff == 1043)
                self.assertEqual(word(descriptor[0]), 1 << 63)
                self.assertEqual(word(descriptor[0] + 8), (1 << 63) | (2 << 60))
                if '-shared' in flags:
                    signed = descriptor if tls else next(
                        row for row in auth_addresses if word(row[0]) >> 60 == 10)
                    ordinary = next(row for row in rows if row[1] & 0xffffffff ==
                                    (1031 if tls else 1025))
                    self.assertNotEqual(signed[0], ordinary[0])
                    self.assertEqual(signed[1] >> 32, ordinary[1] >> 32)
                    self.assertEqual(word(ordinary[0]) >> 32, 0)
                    if tls:
                        self.assertEqual(word(ordinary[0] + 8), 0)
                elif tls:
                    plain = symbols(image)['plain_use'][0]
                    self.assertEqual(struct.unpack('<I', at_address(image, plain + 12, 4))[0],
                                     0xd503201f)  # Only the ordinary call relaxes to NOP.

    def test_mixed_signed_and_unsigned_accesses_get_distinct_slots(self):
        for tls in [False, True]:
            suffix = ('''\n.text
adrp x12,:tlsdesc:tls
ldr x13,[x12,:tlsdesc_lo12:tls]
add x12,x12,:tlsdesc_lo12:tls
.tlsdesccall tls
blr x13
''' if tls else '\n.text\nadrp x12,:got:data\nldr x12,[x12,:got_lo12:data]\n')
            obj = self.obj(GOT_SOURCE + suffix)
            image = elf(self.good(obj, ['-shared']))
            rows = records(image)
            ordinary_type, signed_type, width = (1031, 1043, 16) if tls else (1025, 1042, 8)
            ordinary = [address for address, info, _ in rows if info & 0xffffffff == ordinary_type]
            self.assertEqual(len(ordinary), 1)
            signed = [address for address, info, _ in rows if info & 0xffffffff == signed_type]
            self.assertTrue(signed)
            for address in signed:
                self.assertTrue(address + width <= ordinary[0] or ordinary[0] + width <= address)
            # Pinned23 exercises the independent implementation limitation;
            # the ABI expressly permits implementing the two-slot extension.
            result, _ = self.link(obj, ['-shared'], True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b'both AUTH and non-AUTH', result.stderr)

    def test_qemu_authentication_and_tls_through_standard_signing_records(self):
        source = (Path(__file__).parent / 'fixtures/aarch64-pauth-runtime.s').read_text()
        obj = self.obj(source)
        script = self.root / 'runtime.t'
        script.write_text('''SECTIONS { . = 0x400000; .text : { *(.text*) }
.relr.auth.dyn : { __auth_relr_begin = .; *(.relr.auth.dyn) __auth_relr_end = .; }
.rela.dyn : { __sign_begin = .; *(.rela.dyn) __sign_end = .; }
. = ALIGN(4096); .data : { *(.data*) } .got : { *(.got) }
.tdata : { __tls_image = .; *(.tdata*) } }''')
        for threads in [1, 4]:
            for packed in [False, True]:
                flags = ['-static', '-T', script, f'--threads={threads}', '--defsym=absolute=4660']
                if packed:
                    flags += ['-pie', '--no-dynamic-linker', '--pack-dyn-relocs=relr']
                output = self.good(obj, flags)
                if packed:
                    self.assertEqual(struct.unpack_from('<H', output.read_bytes(), 16)[0], 3)
                    self.assertGreater(len(elf(output)['sections']['.relr.auth.dyn'][1]), 0)
                result = self.tool([ARGS.qemu, '-cpu', 'max', output])
                self.assertEqual(result.returncode, 0, (threads, packed, result.stderr))


if __name__ == '__main__':
    unittest.main()
