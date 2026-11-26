#!/usr/bin/env python3
"""Personality encodings, shared CIE ownership and executable unwinding."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_unwind import check_header, frames
from script_support import require_linux_x86_64


class Personalities(Audit):
    def test_f41_native_throw_destructor_catch_and_partial_frames(self):
        require_linux_x86_64(self)
        (self.root / 'frames.cc').write_text('struct Guard { int *p; ~Guard(){++*p;} };\n'
            'extern "C" __attribute__((noinline)) void keep(int *p){Guard g{p}; throw 42;}\n'
            'extern "C" __attribute__((noinline)) void drop(int *p){Guard g{p}; throw 17;}\n')
        (self.root / 'main.cc').write_text('extern "C" void keep(int*); int main(){int n=0; '
            'try{keep(&n);}catch(int value){return value==42 && n==1 ? 0:91;}return 92;}\n')
        for name in ['frames', 'main']:
            self.checked(['clang++', '-ffunction-sections', '-fdata-sections', '-O1', '-c',
                          self.root / (name + '.cc'), '-o', self.root / (name + '.o')])
        from reference_lld import reference_lld
        for partial in [False, True]:
            obj = self.root / 'frames.o'
            if partial:
                result, obj = self.link('ld.lld', [obj], ['-r'], output='partial.o')
                self.assertEqual(result.returncode, 0, result.stderr)
                result, obj = self.link('ld.lld', [obj], ['-r'], output='partial2.o', reference=True)
                self.assertEqual(result.returncode, 0, result.stderr)
            for reference in [True, False]:
                linker = reference_lld('ld.lld') if reference else self.root / 'ld.lld'
                result = self.tool(['clang++', '--ld-path=' + str(linker),
                                    *([] if reference else ['-Wl,--no-fork,--threads=1']),
                                    '-Wl,--gc-sections,--eh-frame-hdr', self.root / 'main.o', obj,
                                    '-o', self.root / 'throw'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.tool([self.root / 'throw']).returncode, 0)
                elf, _, fdes = frames(self.root / 'throw')
                check_header(elf, fdes)
                symbols = elf.symbols()
                self.assertIn(symbols['keep'][0], {fde['pc'] for fde in fdes})
                self.assertNotIn('drop', symbols)


if __name__ == '__main__':
    Personalities.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
