#!/usr/bin/env -S uv run --managed-python --script
"""Final eleven Y findings: cross-format output and compatibility contracts."""
import struct
import os
import platform
import sys
import unittest
from reference_lld import reference_lld

import elf_family_support as base


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux and a GNU ELF reference linker')
class FinalY(base.Fixture, unittest.TestCase):
    def dump(self, section):
        self.run_tool(['llvm-objcopy', '--dump-section', f'{section}=section.bin', 'out'])
        return (self.root / 'section.bin').read_bytes()

    def test_final_Y17_5_ppc_attributes(self):
        for target, endian in [('powerpc64-linux-gnu', '>'), ('powerpc64le-linux-gnu', '<')]:
            objects = []
            # Build the nested GNU attributes directly; clang's integrated
            # assembler does not implement .gnu_attribute on every target.
            for i, value in enumerate([1, 5]):
                attrs = b'A' + struct.pack(endian + 'I', 15) + b'gnu\0' + b'\1' + struct.pack(endian + 'I', 7) + bytes([4, value])
                objects.append(self.obj(f'attr{i}', '.text\n'
                    '.section .gnu.attributes,"",@progbits\n.byte ' +
                    ','.join(map(str, attrs)) + '\n', target))
            for flags in [[], ['-r']]:
                self.run_tool([self.root / 'bald', '-o', 'out', *flags, *objects])
                data = self.dump('.gnu.attributes')
                self.assertEqual(data[0], ord('A'))
                self.assertEqual(struct.unpack_from(endian + 'I', data, 1)[0], len(data) - 1)
                self.assertEqual(data[-2:], bytes([4, 5]))

    def test_final_Y17_6_v1_script_alias(self):
        obj = self.obj('descriptor', '.abiversion 1\n.text\n.globl _start\n'
                       '_start: bl alias\nnop\n.globl code\ncode: blr\n'
                       '.section .opd,"aw",@progbits\n.p2align 3\n.globl sf\n'
                       '.type sf,@function\nsf: .quad code, .TOC., 0\n', 'powerpc64-linux-gnu')
        (self.root / 's.ld').write_text('alias = sf;')
        self.run_tool([self.root / 'bald', '-o', 'out', obj, '-T', 's.ld'])
        symbols = self.run_tool(['llvm-nm', '-n', 'out']).stdout
        addresses = {line.split()[-1]: int(line.split()[0], 16)
                     for line in symbols.splitlines() if len(line.split()) == 3}
        instruction = struct.unpack_from('>I', self.dump('.text'))[0]
        displacement = instruction & 0x3fffffc
        if displacement & 0x2000000:
            displacement -= 0x4000000
        self.assertEqual(addresses['_start'] + displacement, addresses['code'])

    def test_final_Y17_7_script_toc(self):
        obj = self.obj('toc', '.abiversion 2\n.text\n.globl _start\n_start:\n'
                       'addis 3, 2, value@toc@ha\naddi 3, 3, value@toc@l\nblr\n'
                       '.data\n.globl value\nvalue: .quad 7\n', 'powerpc64le-linux-gnu')
        (self.root / 's.ld').write_text('SECTIONS { . = 0x100000; .text : { *(.text) } '
                                      '.data : { *(.data) } .got : { *(.got) } .TOC. = ADDR(.data) + 0x100; }')
        self.run_tool([self.root / 'bald', '-o', 'out', obj, '-T', 's.ld'])
        hi, lo = struct.unpack_from('<II', self.dump('.text'))
        self.assertEqual((struct.unpack('<h', struct.pack('<H', hi & 0xffff))[0] << 16) + struct.unpack('<h', struct.pack('<H', lo & 0xffff))[0], -0x100)
        for linker in [reference_lld('ld.lld'), self.root / 'ld.lld']:
            result = self.run_tool([linker, '-o', 'out', obj, '-T', 's.ld'], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('.TOC.', result.stderr)

    def test_final_Y17_9_dynamic_dtprel(self):
        obj = self.obj('tlsword', '.abiversion 2\n.section .tdata,"awT",@progbits\n'
                       '.globl gd\n.type gd,@tls_object\ngd: .quad 7\n'
                       '.data\n.quad gd@dtprel+8, .TOC.\n', 'powerpc64le-linux-gnu')
        self.run_tool([self.root / 'bald', '-shared', '-o', 'out', obj])
        self.assertIn('R_PPC64_DTPREL64', self.read('-rW'))
        self.assertRegex(self.read('-rW'), r'gd\s+\+\s+8')
        self.assertRegex(self.read('-sW'), r'LOCAL\s+DEFAULT\s+\d+\s+\.TOC\.')
        self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', '--defsym=.TOC.=123'])
        self.assertRegex(self.read('-sW'), r'GLOBAL\s+DEFAULT\s+ABS\s+\.TOC\.')

    def test_f32_descriptor_alias_chain_and_stored_pointer(self):
        for partial in (False, True):
            obj = self.obj('descriptors', '.abiversion 1\n.text\n.globl _start\n'
                '_start: bl alias\nnop\n.globl code, other\ncode: li 3,41\nblr\n'
                'other: li 3,42\nblr\n.section .opd,"aw",@progbits\n.p2align 3\n'
                '.globl sf, second\n.type sf,@function\nsf: .quad code, .TOC., 0\n'
                '.type second,@function\nsecond: .quad other, .TOC., 0\n'
                '.data\n.globl pointer\npointer: .quad alias\n', 'powerpc64-linux-gnu')
            if partial:
                self.run_tool([self.root / 'bald', '-r', obj, '-o', 'combined.o'])
                obj = 'combined.o'
            for definition, target in [('alias = sf;', 'code'), ('middle = second; alias = middle;', 'other'), ('alias = sf + 24;', 'other')]:
                (self.root / 'alias.ld').write_text(definition)
                rejected = self.run_tool([reference_lld('ld.lld'), obj, '-T', 'alias.ld', '-o', 'out'], success=False)
                self.assertIn('ABI version 1 is not supported', rejected.stderr)
                drivers = [self.root / 'bald']
                if os.environ.get('BALD_REFERENCE_PPC64_LD'):
                    drivers.insert(0, os.environ['BALD_REFERENCE_PPC64_LD'])
                for driver in drivers:
                    self.run_tool([driver, obj, '-T', 'alias.ld', '-o', 'out'])
                    symbols = self.run_tool(['llvm-nm', '-n', 'out']).stdout
                    addresses = {line.split()[-1]: int(line.split()[0],16)
                                 for line in symbols.splitlines() if len(line.split()) == 3}
                    pointer = struct.unpack_from('>Q', self.dump('.data'))[0]
                    self.assertEqual(pointer, addresses['sf' if target == 'code' else 'second'])
                    text = self.dump('.text')
                    word = struct.unpack_from('>I', text)[0]
                    displacement = word & 0x3fffffc
                    if displacement & 0x2000000: displacement -= 0x4000000
                    # GNU treats script names as raw call addresses here; Bald's
                    # recorded bare aliases explicitly preserve descriptor identity.
                    expected = pointer if driver != self.root/'bald' or '+ 24' in definition else addresses[target]
                    self.assertEqual(addresses['_start']+displacement, expected)
                    opd = self.dump('.opd')
                    descriptor = pointer-addresses['sf']
                    self.assertEqual(struct.unpack_from('>Q',opd,descriptor)[0], addresses[target])
                    self.assertEqual(struct.unpack_from('>Q',opd,descriptor+16)[0], 0)


    def test_f30_arm_thumb_targets_after_partial_link(self):
        for partial in (False, True):
            for typed in (False, True):
                caller = self.obj('state-caller', '.syntax unified\n.arch armv7-a\n.thumb\n.text\n'
                    '.globl _start\n.type _start,%function\n.thumb_func\n_start: bl target\nblx arm_target\nbx lr\n',
                    'armv7a-linux-gnueabihf')
                target = self.obj('state-target', '.syntax unified\n.arch armv7-a\n.thumb\n.text\n'
                    '.globl target\n' + ('.type target,%function\n.thumb_func\n' if typed else '') +
                    'target: bx lr\n.arm\n.globl arm_target\n.type arm_target,%function\narm_target: bx lr\n',
                    'armv7a-linux-gnueabihf')
                inputs = [caller,target]
                if partial:
                    self.run_tool([self.root/'bald','-r',*inputs,'-o','state-partial.o'])
                    inputs = ['state-partial.o']
                observations = []
                for driver in [reference_lld('ld.lld'),self.root/'ld.lld']:
                    self.run_tool([driver,*inputs,'-o','out'])
                    dis = self.run_tool(['llvm-objdump','-d','--no-show-raw-insn','--triple=thumbv7a','out']).stdout
                    start = dis.split('<_start>:')[1].split('\n\n')[0]
                    calls = [line.split(':',1)[1].strip().split()[0] for line in start.splitlines() if ':' in line][:2]
                    self.assertEqual(calls,['bl','blx'])
                    observations.append(calls)
                self.assertEqual(*observations)


    def test_f30_equal_address_untyped_alias_keeps_blx_through_veneer(self):
        obj = self.obj('equal-state', '.syntax unified\n.arch armv7-a\n.thumb\n'
            '.section .caller,"ax"\n.globl _start\n.thumb_func\n_start: blx alias\nbx lr\n'
            '.section .target,"ax"\n.globl raw_label, arm_equal\nraw_label:\narm_equal: bx lr\n',
            'armv7a-linux-gnueabihf')
        for far in (False,True):
            address = 0x3000000 if far else 0x11000
            (self.root/'state.ld').write_text('alias = raw_label; SECTIONS { '
                '.caller 0x10000 : { *(.caller) } .target '+hex(address)+' : { *(.target) } }')
            for partial in (False,True):
                source = obj
                if partial:
                    self.run_tool([self.root/'bald','-r',obj,'-o','equal-part.o'])
                    source = 'equal-part.o'
                for driver in [reference_lld('ld.lld'),self.root/'ld.lld']:
                    self.run_tool([driver,source,'-T','state.ld','-o','out'])
                    dis = self.run_tool(['llvm-objdump','-d','--no-show-raw-insn','--triple=thumbv7a','out']).stdout
                    first = dis.split('<_start>:')[1].splitlines()[1]
                    if not far: self.assertIn('blx',first)
                    if far:
                        # The ARM-state veneer carries the even target address;
                        # code bytes happen to be Thumb, but no Thumb function
                        # metadata authorizes a transition change for this label.
                        data = self.dump('.caller')
                        if driver == reference_lld('ld.lld'):
                            self.assertRegex(dis,r'movw\s+r12, #0x0')
                            self.assertRegex(dis,r'movt\s+r12, #0x300')
                            self.assertRegex(dis,r'bx\s+r12')
                        else:
                            self.assertEqual(data[8:12],bytes.fromhex('7847c046'))
                            delta = struct.unpack_from('<I',data,20)[0]
                            self.assertEqual((0x10008+16+delta)&0xffffffff,address)
                            self.assertEqual(address&1,0)


    def test_f32_far_call_addend_and_descriptor_pointer_with_script_toc(self):
        obj = self.obj('far-descriptor', '.abiversion 1\n.text\n.globl _start\n'
            '_start: bl alias+4\nnop\n.section .far,"ax",@progbits\n.globl code\ncode: nop\nblr\n'
            '.section .opd,"aw",@progbits\n.p2align 3\n.globl sf\n.type sf,@function\n'
            'sf: .quad code, .TOC., 0\n.quad code+4, .TOC., 0\n.data\n.quad alias+24\n',
            'powerpc64-linux-gnu')
        (self.root/'far.ld').write_text('alias = sf; SECTIONS { '
            '.text 0x10000 : { *(.text) } .far 0x3000000 : { *(.far) } '
            '.opd 0x4000000 : { *(.opd) } .data 0x5000000 : { *(.data) } .TOC. = 0x5008000; }')
        for partial in (False,True):
            source = obj
            if partial:
                self.run_tool([self.root/'bald','-r',obj,'-o','far-part.o'])
                source = 'far-part.o'
            self.run_tool([self.root/'bald',source,'-T','far.ld','-o','out'])
            text = self.dump('.text')
            call, high, low, mtctr, bctr = struct.unpack_from('>I4xIIII',text)
            self.assertEqual(call&0x3fffffc,8)
            self.assertEqual((mtctr,bctr),(0x7d8903a6,0x4e800420))
            signed = lambda n: n-65536 if n&32768 else n
            self.assertEqual(0x5008000+(signed(high&65535)<<16)+signed(low&65535),0x3000004)
            self.assertEqual(struct.unpack_from('>Q',self.dump('.data'))[0],0x4000018)
            opd = self.dump('.opd')
            self.assertEqual(struct.unpack_from('>QQQ',opd,24),(0x3000004,0x5008000,0))



if __name__ == '__main__':
    unittest.main()
