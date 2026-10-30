#!/usr/bin/env python3
"""GNU executable symver exports obey every version node's base-name rules."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Versions(Audit):
    def test_named_nodes_classify_executable_symver_by_base_name(self):
        dependency = self.obj('dependency', '.text\n.globl dependency\n.type dependency,@function\ndependency: ret\n')
        self.checked(['ld', '-shared', dependency, '-o', self.root / 'libdependency.so'])
        obj = self.obj('versions', '.text\n.globl _start,old,new,keep\n'
                       '.globl x\nx: ret\n.type old,@function\n.type new,@function\n.type keep,@function\n'
                       '_start: call dependency@PLT; xor %edi,%edi; mov $60,%eax; syscall\n'
                       'old: ret\nnew: ret\nkeep: ret\n'
                       '.symver old,f@VX,remove\n.symver new,f@@VY,remove\n')
        maps = [
            'VX { global: keep; }; VY { local: *; } VX;',
            'VX { global: keep; }; VY { global: x; } VX; VZ { local: *; } VY;',
            'VX { global: keep; f; }; VY { global: x; } VX;',
            'VX { global: keep; }; VY { global: f; } VX;',
        ]
        for text in maps:
            script = self.root / 'versions.map'
            script.write_text(text)
            for mode in ([], ['-pie'], ['-shared']):
                for dynamic in ([], ['-E']):
                    for flavor in ('bald', 'ld.lld'):
                        with self.subTest(script=text, mode=mode, dynamic=dynamic, flavor=flavor):
                            exports = []
                            for reference in (True, False):
                                result, image = self.link(flavor, [obj, self.root / 'libdependency.so'],
                                    [*mode, *dynamic, '--version-script=' + str(script)], reference=reference)
                                self.assertEqual(result.returncode, 0, result.stderr.decode())
                                report = self.checked(['readelf', '--dyn-syms', '-W', image]).decode()
                                exports.append(set(re.findall(r'\b(?:f|keep)@@?\w+', report)))
                            self.assertEqual(*exports)
                            if flavor == 'bald' and dynamic and mode != ['-shared'] and text in maps[:2]:
                                self.assertEqual(exports[1], {'keep@@VX'})


    def test_hidden_versions_are_absent_from_runtime_lookup(self):
        source = self.root / 'runtime.c'
        source.write_text('#define _GNU_SOURCE\n#include <dlfcn.h>\n'
                          'int old(void){return 1;} int new(void){return 2;} int keep(void){return 3;}\n'
                          '__asm__(".symver old,f@VX"); __asm__(".symver new,f@@VY");\n'
                          'int main(void){return dlvsym(RTLD_DEFAULT,"f","VX") != 0 || dlvsym(RTLD_DEFAULT,"f","VY") != 0;}\n')
        (self.root / 'ld').symlink_to(self.binary)
        for text in ('VX { global: keep; }; VY { local: *; } VX;',
                     'VX { global: keep; }; VY { global: x; } VX; VZ { local: *; } VY;'):
            script = self.root / 'runtime.map'
            script.write_text(text)
            for pie in ('-pie', '-no-pie'):
                for own in (False, True):
                    driver = ['-B' + str(self.root)] if own else ['-fuse-ld=bfd']
                    image = self.root / 'runtime'
                    self.checked(['gcc', *driver, pie, '-rdynamic', source,
                                  '-Wl,--version-script=' + str(script), '-o', image])
                    self.assertEqual(self.tool([image]).returncode, 0)


if __name__ == '__main__':
    unittest.main()
