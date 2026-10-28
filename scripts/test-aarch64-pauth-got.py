#!/usr/bin/env python3
"""Authenticated GOT/TLSDESC byte contracts, distinct slots and retained replay.

Pinned LLD23 covers supported GOT forms and descriptor fields595–597; CALL598,
weak-null/absolute corrections, mixed signed/unsigned and AUTH_IRELATIVE are
ABI controls beyond that pinned implementation.
"""
from pathlib import Path
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:
    sys.argv.remove('--reference-only')
Audit.binary = Path(sys.argv.pop(1)).resolve()


def headers(path):
    data = bytearray(path.read_bytes())
    endian = '>' if data[5] == 2 else '<'
    table = struct.unpack_from(endian+'Q', data, 40)[0]
    count, strings = struct.unpack_from(endian+'HH', data, 60)
    rows = [struct.unpack_from(endian+'IIQQQQIIQQ', data, table+64*i) for i in range(count)]
    names = data[rows[strings][4]:rows[strings][4]+rows[strings][5]]
    labels = [bytes(names[h[0]:]).split(b'\0', 1)[0].decode() for h in rows]
    return data, endian, rows, labels


def authenticate(path, mapping, sections=('.text.auth',)):
    data, endian, rows, labels = headers(path)
    for row in rows:
        if row[1] != 4 or labels[row[7]] not in sections:
            continue
        for at in range(row[4], row[4]+row[5], 24):
            info = struct.unpack_from(endian+'Q', data, at+8)[0]
            if info & 0xffffffff in mapping:
                struct.pack_into(endian+'Q', data, at+8,
                                 (info & 0xffffffff00000000) | mapping[info & 0xffffffff])
    path.write_bytes(data)


def relocs(path):
    data, endian, rows, _ = headers(path)
    return [struct.unpack_from(endian+'QQq', data, at)
            for row in rows if row[1] == 4 and row[2] & 2
            for at in range(row[4], row[4]+row[5], 24)]


def word_at(path, address):
    image = Elf(path)
    endian = '>' if image.data[5] == 2 else '<'
    return struct.unpack(endian+'Q', image.bytes_at(address, 8))[0]


def signed(value, width):
    return value-(1 << width) if value & (1 << (width-1)) else value


def slot_address(path, section='.text.auth'):
    image = Elf(path)
    address = image.symbols()['plain' if section == '.text.plain' else '_start'][0]
    page, load = struct.unpack_from('<II', image.bytes_at(address,8))
    delta = ((page >> 29) & 3) | (((page >> 5) & 0x7ffff) << 2)
    return (address & ~4095)+(signed(delta, 21) << 12)+(((load >> 10) & 0xfff) << 3)


ADDRESS = {311:590, 312:591, 277:593, 309:588, 274:594}
TLS = {562:595, 563:596, 564:597, 569:598}
CODE = '''.section .text.auth,"ax",@progbits
.globl _start
.type _start,@function
_start:
adrp x8,:got:v
ldr x9,[x8,:got_lo12:v]
add x8,x8,:lo12:v
ldr x10,:got:v
adr x11,v
ret
'''
TLS_CODE = '''.arch armv8.3-a
.section .text.auth,"ax",@progbits
.globl _start
_start:
adrp x0,:tlsdesc:v
ldr x16,[x0,:tlsdesc_lo12:v]
add x0,x0,:tlsdesc_lo12:v
.tlsdesccall v
blraa x16,x0
ret
'''


class AuthGot(Audit):
    def obj(self, name, source, target="aarch64-linux-gnu", flags=()):
        return super().obj(name, source, target, flags)

    def good(self, obj, flags=(), reference=False, output='image'):
        result, path = self.link('ld.lld', obj if isinstance(obj,list) else [obj], flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return path

    def only_candidate(self):
        if REFERENCE_ONLY:
            self.skipTest('ABI case beyond pinned LLD23 supported subset')

    def test_supported_auth_got_fields_and_schemas(self):
        for target in ['aarch64-linux-gnu', 'aarch64_be-linux-gnu']:
            for function in [False, True]:
                for imported in [False, True]:
                    declaration = '.globl v\n.type v,@'+('function' if function else 'object')+'\n'
                    if not imported:
                        declaration += '.hidden v\n'+('.text\nv: ret\n' if function else '.data\nv: .quad 42\n')
                    obj = self.obj('addresses', CODE+declaration, target)
                    authenticate(obj, ADDRESS)
                    for reference in ([True] if REFERENCE_ONLY else [True, False]):
                        with self.subTest(target=target, function=function, imported=imported, reference=reference):
                            path = self.good(obj, ['-shared', '--no-relax'], reference)
                            rows = relocs(path)
                            auth = [r for r in rows if r[1] & 0xffffffff in [1041,1042]]
                            self.assertEqual(len(auth), 1, rows)
                            address, info, addend = auth[0]
                            self.assertEqual(info & 0xffffffff, 1042 if imported else 1041)
                            self.assertEqual(word_at(path, address), 0x8000000000000000 if function else 0xa000000000000000)
                            self.assertEqual(slot_address(path), address)
                            image = Elf(path); pc = image.symbols()['_start'][0]
                            words = struct.unpack_from('<5I', image.bytes_at(pc,20))
                            self.assertEqual((words[2] >> 10) & 0xfff, address & 4095)
                            self.assertEqual(pc+12+(signed((words[3] >> 5) & 0x7ffff,19) << 2), address)
                            delta = ((words[4] >> 29) & 3) | (((words[4] >> 5) & 0x7ffff) << 2)
                            self.assertEqual(pc+16+signed(delta,21), address)
                            if not imported:
                                self.assertEqual(addend, image.symbols()['v'][0])
                    if not REFERENCE_ONLY:
                        self.compare('ld.lld', [obj], ['-shared', '--no-relax'])

    def test_signed_and_unsigned_slots_for_one_symbol_do_not_alias(self):
        self.only_candidate()
        plain = '.section .text.plain,"ax"\n.globl plain\nplain: adrp x8,:got:v\nldr x9,[x8,:got_lo12:v]\nret\n'
        obj = self.obj('mixed', CODE+plain+'.data\n.globl v\n.hidden v\nv: .quad 42\n')
        authenticate(obj, ADDRESS)
        flags = ['-shared', '--no-relax']
        path = self.good(obj, flags)
        auth, ordinary = slot_address(path), slot_address(path, '.text.plain')
        self.assertNotEqual(auth, ordinary)
        self.assertEqual(word_at(path, auth), 0xa000000000000000)
        self.assertEqual(word_at(path, ordinary), Elf(path).symbols()['v'][0])
        self.assertCountEqual([r[1] & 0xffffffff for r in relocs(path)], [1041,1027])
        self.compare('ld.lld', [obj], flags)

    def test_descriptors_keep_authentication_while_ordinary_tls_relaxes(self):
        plain = TLS_CODE.replace('.text.auth', '.text.plain').replace('.globl _start','').replace('_start:', 'plain:').replace('blraa x16,x0','blr x16')
        obj = self.obj('tls', TLS_CODE+plain+'.section .tdata,"awT",@progbits\n.quad 7\n.globl v\n.hidden v\nv: .quad 42\n')
        authenticate(obj, TLS)
        for reference in ([True] if REFERENCE_ONLY else [True,False]):
            if reference:
                oracle = self.obj('oracle',TLS_CODE+'.section .tdata,"awT",@progbits\n.quad 7\n.globl v\n.hidden v\nv: .quad 42\n')
                authenticate(oracle,TLS)
                # Pinned LLD23 lacks CALL598; its other AUTH relocations still
                # keep the call instruction and authenticated descriptor.
                authenticate(oracle, {598:0})
                selected = oracle
            else:
                selected = obj
            path = self.good(selected, ['-pie', '--no-dynamic-linker'], reference)
            rows = [r for r in relocs(path) if r[1] & 0xffffffff == 1043]
            self.assertEqual(len(rows), 1)
            address, info, addend = rows[0]
            self.assertEqual(info >> 32, 0)
            self.assertEqual(addend, 8)
            self.assertEqual(word_at(path,address),0x8000000000000000)
            self.assertEqual(word_at(path,address+8),0xa000000000000000)
            image = Elf(path)
            self.assertEqual(struct.unpack_from('<I', image.bytes_at(image.symbols()['_start'][0],16),12)[0],0xd73f0a00)
            if not reference:
                self.assertEqual(struct.unpack_from('<I', image.bytes_at(image.symbols()['plain'][0],16),12)[0],0xd503201f)
        if not REFERENCE_ONLY:
            self.compare('ld.lld',[obj],['-pie','--no-dynamic-linker'])

    def test_nonpreemptible_weak_and_absolute_entries_follow_abi(self):
        self.only_candidate()
        for declaration, expected, kind in [('.weak v\n',0,None),('.globl v\n.set v,0x12345678\n',0xa000000000000000,580)]:
            obj = self.obj('special', CODE+('.weak v\n' if kind is None else '.globl v\n'))
            authenticate(obj, ADDRESS)
            objects = [obj] if kind is None else [obj,self.obj('absolute-definition',declaration)]
            path = self.good(objects, ['-pie','--no-dynamic-linker'])
            address = slot_address(path)
            self.assertEqual(word_at(path,address),expected)
            rows = [r for r in relocs(path) if r[0] == address]
            if kind is None:self.assertEqual(rows,[])
            else:self.assertEqual(rows,[(address,kind,0x12345678)])
            self.compare('ld.lld',objects,['-pie','--no-dynamic-linker'])

    def test_local_ifunc_uses_raw_resolver_with_and_without_plain_references(self):
        self.only_candidate()
        for mixed in [False,True]:
            plain = '.section .text.plain,"ax"\n.globl plain\nplain: adrp x8,:got:v\nldr x9,[x8,:got_lo12:v]\nret\n' if mixed else ''
            definition = '.text\n.globl v,raw_resolver\n.hidden v\n.type v,@gnu_indirect_function\nv:\nraw_resolver: adr x0,impl\nret\nimpl: mov x0,42\nret\n'
            obj = self.obj('ifunc',CODE+plain+definition)
            authenticate(obj,ADDRESS)
            path = self.good(obj,['-shared','--no-relax'])
            auth = [r for r in relocs(path) if r[1] & 0xffffffff == 1044]
            self.assertEqual(len(auth),1)
            address, info, addend = auth[0]
            self.assertEqual(addend,Elf(path).symbols()['raw_resolver'][0])
            self.assertEqual(word_at(path,address),0x8000000000000000)
            self.assertEqual(slot_address(path),address)
            if not mixed:self.assertNotIn('.iplt',Elf(path).sections)
            self.compare('ld.lld',[obj],['-shared','--no-relax'])

    def test_all_auth_got_generating_forms_share_one_authenticated_entry(self):
        self.only_candidate()
        names = ['G0','G0_NC','G1','G1_NC','G2','G2_NC','G3']
        source = CODE
        for index, name in enumerate(names):
            shift = (index // 2)*16
            opcode = (0xf2800000 if name.endswith('_NC') else 0xd2800000) | ((shift // 16) << 21) | 2
            source += f'.inst {opcode:#x}\n.reloc .-4,R_AARCH64_MOVW_GOTOFF_{name},v\n'
        source += '.inst 0xf940010c\n.reloc .-4,R_AARCH64_LD64_GOTOFF_LO15,v\n'
        source += '.inst 0xf940010c\n.reloc .-4,R_AARCH64_LD64_GOTPAGE_LO15,v\n'
        source += '.data\n.globl v\n.hidden v\nv: .quad 42\n'
        obj = self.obj('all-forms',source)
        mapping = {**ADDRESS, **{300+i:581+i for i in range(7)}, 310:589, 313:592}
        authenticate(obj,mapping)
        path = self.good(obj,['-shared','--no-relax'])
        rows = [r for r in relocs(path) if r[1] & 0xffffffff == 1041]
        self.assertEqual(len(rows),1)
        slot = rows[0][0]; image = Elf(path)
        got = image.sections['.got'][3]; offset = slot-got
        words = struct.unpack('<9I',image.bytes_at(image.symbols()['_start'][0]+24,36))
        for index,word in enumerate(words[:7]):
            self.assertEqual((word>>5)&0xffff,(offset>>((index//2)*16))&0xffff)
            self.assertEqual((word>>29)&3,3 if names[index].endswith('_NC') else 2)
        self.assertEqual(((words[7]>>10)&0xfff)<<3,offset)
        self.assertEqual(((words[8]>>10)&0xfff)<<3,slot-(got&~4095))
        self.compare('ld.lld',[obj],['-shared','--no-relax'])

    def test_partial_relocations_survive_and_dead_auth_inputs_allocate_no_slot(self):
        self.only_candidate()
        obj = self.obj('partial',CODE+'.data\n.globl v\n.hidden v\nv: .quad 42\n.section .text.dead,"ax"\nadrp x8,:got:dead\nldr x9,[x8,:got_lo12:dead]\nret\n.data\n.hidden dead\ndead: .quad 9\n')
        authenticate(obj,ADDRESS,('.text.auth','.text.dead'))
        partial = self.good(obj,['-r'],output='partial.o')
        data,endian,rows,_ = headers(partial)
        kinds = [struct.unpack_from(endian+'Q',data,at+8)[0] & 0xffffffff
                 for h in rows if h[1] == 4 for at in range(h[4],h[4]+h[5],24)]
        self.assertIn(590,kinds); self.assertIn(593,kinds)
        flags = ['-pie','--no-dynamic-linker','--gc-sections','-e','_start']
        path = self.good(partial,flags)
        self.assertEqual(len([r for r in relocs(path) if r[1] & 0xffffffff == 1041]),1)
        self.assertNotIn('.text.dead',Elf(path).sections)
        self.compare('ld.lld',[partial],flags)

if __name__ == '__main__':
    unittest.main()
