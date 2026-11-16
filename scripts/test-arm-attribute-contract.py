#!/usr/bin/env python3
"""Emitted ARM requirements must cover the retained inputs, including partial links."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit


class ArmRequirements(Audit):
    def assert_v7(self, image):
        attrs = self.checked(['readelf', '-A', image])
        self.assertIn(b'Tag_CPU_arch: v7\n', attrs)
        self.assertNotIn(b'Tag_CPU_arch: v4T', attrs)

    def test_required_architecture_survives_input_order_and_partial_links(self):
        for target in ['armv7a-linux-gnueabi', 'armebv7a-linux-gnueabi']:
            old = self.obj('v4t', '.eabi_attribute 6,2\n.eabi_attribute 8,1\n.text\n.globl _start\n_start:bx lr\n', target)
            new = self.obj('v7', '.eabi_attribute 6,10\n.eabi_attribute 8,1\n.text\n.globl newer\nnewer:.inst 0xe3000001\nbx lr\n', target)
            self.assertIn(b'Tag_CPU_arch: v4T', self.checked(['readelf', '-A', old]))
            for flavor in ['bald', 'ld.lld']:
                flags = ['--personality=gnu'] if flavor == 'bald' else ['--personality=lld']
                final_flags = [*flags, *(['--be8'] if target.startswith('armeb') else [])]
                for objects in [[old, new], [new, old]]:
                    with self.subTest(target=target, flavor=flavor, first=objects[0].name):
                        image, _ = self.compare(flavor, objects, final_flags)
                        self.assert_v7(image)
                        result, partial = self.link(flavor, objects, [*flags, '-r'], output='partial.o')
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        self.assert_v7(partial)
                        image, _ = self.compare(flavor, [partial], final_flags)
                        self.assert_v7(image)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
