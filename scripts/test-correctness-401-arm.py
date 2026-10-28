#!/usr/bin/env python3
"""ARM branch encodings, stub mapping and LLD attribute compatibility."""
import shutil
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf
from correctness_elf_facts import elf as facts


class Arm(Audit):
    def assert_mapping(self, image, section, prefix):
        index = list(elf(image)['sections']).index(section)
        lines = self.checked(['readelf', '-sW', image]).decode().splitlines()
        self.assertTrue(any(len(parts := line.split()) >= 8 and parts[-2] == str(index)
                            and parts[-1].startswith(prefix) for line in lines), (section, prefix))

    def test_f456_thumb1_long_call_uses_a_reachable_thunk(self):
        obj = self.obj('long', '.arch armv5te\n.syntax unified\n.thumb\n.section .text.a,"ax"\n.globl _start\n.type _start,%function\n.thumb_func\n_start: bl far\nmovs r7,#1\nsvc #0\n.section .text.b,"ax"\n.globl far\n.type far,%function\n.thumb_func\nfar: movs r0,#42\nbx lr\n', target='thumbv5te-linux-gnueabi')
        script = self.root/'long.ld'
        script.write_text('SECTIONS{ .a 0x10000:{*(.text.a)} .b 0x610000:{*(.text.b)} }')
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [obj], ['-T', script, '-e', '_start'])
            self.assertEqual(result.returncode, 0, result.stderr)
            qemu = shutil.which('qemu-arm-static')
            if qemu:
                self.assertEqual(self.tool([qemu, '-cpu', 'arm926', image]).returncode, 42)
            self.assert_mapping(image, '.a', '$a')

    def test_f460_weak_thumb_calls_use_an_instruction_the_core_has(self):
        obj = self.obj('weak', '.arch armv6\n.syntax unified\n.thumb\n.globl _start\n.type _start,%function\n.thumb_func\n_start: movs r0,#7\nbl missing\nmovs r7,#1\nsvc #0\n.weak missing\n', target='thumbv6-linux-gnueabi')
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [obj])
            self.assertEqual(result.returncode, 0, result.stderr)
            text = elf(image)['sections']['.text'][1]
            self.assertNotIn(bytes.fromhex('aff30080'), text)
            qemu = shutil.which('qemu-arm-static')
            if qemu:
                self.assertEqual(self.tool([qemu, '-cpu', 'arm1136', image]).returncode, 7)

    def test_f458_v4t_plt_call_is_bl_and_f457_has_stub_mapping(self):
        definition = self.obj('definition', '.arch armv4t\n.globl imported\n.type imported,%function\nimported: bx lr\n', target='armv4t-linux-gnueabi')
        result, library = self.link('ld.lld', [definition], ['-shared'], output='library.so', reference=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        obj = self.obj('call', '.arch armv4t\n.syntax unified\n.thumb\n.globl _start\n.type _start,%function\n.thumb_func\n_start: bl imported\nbx lr\n', target='thumbv4t-linux-gnueabi')
        for flavor in ['bald', 'ld.lld']:
            result, image = self.link(flavor, [obj, library])
            self.assertEqual(result.returncode, 0, result.stderr)
            text = elf(image)['sections']['.text'][1]
            half = struct.unpack_from('<H', text, 2)[0]
            self.assertEqual(half & 0xf800, 0xf800)
            self.assert_mapping(image, '.plt', '$a')
            self.assert_mapping(image, '.plt', '$d')

    def test_f459_lld_allows_conflicting_arm_architectures_and_absent_vfp_tag(self):
        pairs = [('armv5te-linux-gnueabi', 'armv7a-linux-gnueabihf'), ('thumbv7m-none-eabi', 'armv7a-linux-gnueabi')]
        for first, second in pairs:
            objects = []
            for index, target in enumerate([first,second]):
                source = self.root/f'f{index}.c'
                source.write_text(f'double f{index}(double x){{return x*2;}}')
                output = source.with_suffix('.o')
                self.checked(['clang', '--target='+target, '-O2', '-c', source, '-o', output])
                objects.append(output)
            result, _ = self.link('ld.lld', objects, ['-r'])
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_f459_ppc_lld_keeps_first_input_attributes(self):
        objects = [self.obj('ppc'+str(i), f'.gnu_attribute 4,{tag}\n.globl f{i}\nf{i}: nop\n', target='powerpc64le-linux-gnu') for i,tag in enumerate([1,2])]
        first = elf(objects[0])['sections']['.gnu.attributes'][1]
        result, image = self.link('ld.lld', objects, ['-r'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(elf(image)['sections']['.gnu.attributes'][1], first)
        result, _ = self.link('bald', objects, ['-r'])
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Arm.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
