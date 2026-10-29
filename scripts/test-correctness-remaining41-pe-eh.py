#!/usr/bin/env python3
"""F1279: real i386 DW2 exceptions and discarded COMDAT FDEs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--binaries', type=Path, required=True)
parser.add_argument('--frontend', choices=['native', 'universal'], required=True)
parser.add_argument('--reference-only', action='store_true')
options, rest = parser.parse_known_args()
sys.argv = [sys.argv[0], *rest]


class Unwind(Audit):
    binary = options.binaries.resolve() / ('bald-pe' if options.frontend == 'native' else 'bald')

    def setUp(self):
        super().setUp()
        (self.root / 'ld').symlink_to(self.binary)
        self.header = ('struct E{int v;}; struct G{int*p;~G(){++*p;}}; '
            '__attribute__((noinline)) void thrower(int); '
            'inline __attribute__((noinline)) int mid(int x,int*c){G g{c}; '
            'volatile char b[64]; b[x&63]=1; thrower(x); return b[3]+x;} int use1(int,int*);\n')
        (self.root / 'h.h').write_text(self.header)
        (self.root / 'a.cc').write_text('#include "h.h"\nint use1(int x,int*c){return mid(x,c)*2;}\n')
        (self.root / 'b.cc').write_text('#include "h.h"\nextern "C" int printf(const char*,...);\n'
            'void thrower(int x){if(x>1)throw E{x};} int use2(int x,int*c){return mid(x,c)*3;} '
            'int main(int c,char**){int n=0;for(int i=0;i<3;i++){try{use2(c+1,&n);}catch(E&e){printf("caught2 %d\\n",e.v);} '
            'try{use1(c+2,&n);}catch(E&e){printf("caught1 %d\\n",e.v);}}printf("dtors %d\\n",n);}\n')
        self.compile('a', ['-O0'])
        self.compile('b', ['-O2', '-fomit-frame-pointer'])
        self.objects = {name: self.root / (name + '.o') for name in ['a', 'b']}
        for obj in self.objects.values():
            sections = self.sections(obj)
            self.assertIn('.eh_frame', sections)
            self.assertFalse(sections['.eh_frame'] & 0x1000)
            self.assertTrue(any(name.startswith('.text$_Z3mid') and flags & 0x1000 for name, flags in sections.items()))
        dlls = [self.checked(['i686-w64-mingw32-g++', '-print-file-name=' + name]).decode().strip()
                for name in ['libgcc_s_dw2-1.dll', 'libstdc++-6.dll']]
        self.dll_path = ';'.join(sorted({str(Path(name).parent) for name in dlls}))

    def compile(self, name, flags):
        self.checked(['clang++', '--target=i686-w64-mingw32', *flags, '-c',
                      self.root / (name + '.cc'), '-o', self.root / (name + '.o')])

    @staticmethod
    def sections(obj):
        data = obj.read_bytes()
        count, symptr, symbols = struct.unpack_from('<H', data, 2)[0], struct.unpack_from('<I', data, 8)[0], struct.unpack_from('<I', data, 12)[0]
        strings = data[symptr + symbols * 18:]
        result = {}
        for i in range(count):
            at = 20 + i * 40
            name = data[at:at + 8].split(b'\0')[0]
            if name.startswith(b'/'):
                off = int(name[1:]);name = strings[off:].split(b'\0')[0]
            result[name.decode()] = struct.unpack_from('<I', data, at + 36)[0]
        return result

    def image(self, flavor, order, reference=False, output='out.exe', warm=False, incremental=False):
        image = self.root / output
        image.parent.mkdir(exist_ok=True)
        plan = self.tool(['i686-w64-mingw32-g++', '-###', *[self.objects[name] for name in order], '-o', image])
        text = plan.stderr.decode()
        self.assertEqual(plan.returncode, 0, text)
        original = shlex.split(next(line for line in text.splitlines() if 'collect2 ' in line))[1:]
        # Execute the driver's complete CRT/library plan directly. Cross GCC's
        # collect2 can ignore -B/--fuse-ld, which would silently test system ld.
        arguments = []
        cursor = 0
        while cursor < len(original):
            value = original[cursor];cursor += 1
            if value == '-plugin':
                cursor += 1;continue
            if value.startswith(('-plugin-opt=', '-fuse-ld=')):
                continue
            arguments.append(value)
        binary = ('i686-w64-mingw32-ld' if flavor == 'ld' else reference_lld('ld.lld')) if reference else self.root / flavor
        process = [] if reference else ['--no-fork', '--threads=1']
        if warm:
            process += ['--incremental', '--stats']
        elif incremental:
            process += ['--incremental']
        command = [binary, *process, '--no-insert-timestamp', *arguments]
        result = self.tool(command, cache=warm)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        if warm:
            entry = {'test': self.id(), 'status': result.returncode, 'command': list(map(str, command)),
                     'stderr': result.stderr.decode(errors='replace'), 'sha256': hashlib.sha256(image.read_bytes()).hexdigest()}
            self.routes.append(entry)
            if os.environ.get('BALD_COMPLETION_ROUTES'):
                with open(os.environ['BALD_COMPLETION_ROUTES'], 'a') as stream:
                    stream.write(json.dumps(entry) + '\n')
        return image, result

    def frame_proof(self, image):
        symbols = self.checked(['i686-w64-mingw32-nm', image]).decode()
        values = re.findall(r'^([0-9a-fA-F]+) [Tt] _+Z3midiPi$', symbols, re.M)
        self.assertEqual(len(values), 1, symbols[-3000:])
        address = int(values[0], 16)
        frames = self.checked(['llvm-dwarfdump', '--eh-frame', image]).decode()
        starts = [int(value, 16) for value in re.findall(r' FDE [^\n]*pc=([0-9a-fA-F]+)\.\.\.', frames)]
        self.assertEqual(starts.count(address), 1, '\n'.join(line for line in frames.splitlines() if ' FDE ' in line))
        self.assertIn(0, starts)

    def execute(self, image):
        environment = dict(os.environ, WINEDEBUG='-all', WINEPATH=self.dll_path, WINEDLLOVERRIDES='winedbg.exe=d')
        result = subprocess.run(['wine', image], cwd=self.root, env=environment, capture_output=True, timeout=90)
        output = result.stdout.decode(errors='replace').replace('\r', '')
        self.assertEqual(result.returncode, 0, (output + result.stderr.decode(errors='replace'))[-4000:])
        self.assertEqual(output, ('caught2 2\ncaught1 3\n' * 3) + 'dtors 6\n')

    def test_F1279_each_input_order_has_one_winner_FDE(self):
        for order in [('a', 'b'), ('b', 'a')]:
            for flavor in ['ld', 'ld.lld']:
                for reference in ([True] if options.reference_only else [True, False]):
                    with self.subTest(order=order, flavor=flavor, reference=reference):
                        image, _ = self.image(flavor, order, reference)
                        self.frame_proof(image)

    def test_F1279_CXX_exceptions_and_retained_loser_edit(self):
        for order in [('a', 'b'), ('b', 'a')]:
            for flavor in ['ld', 'ld.lld']:
                for reference in ([True] if options.reference_only else [True, False]):
                    with self.subTest(order=order, flavor=flavor, reference=reference):
                        image, _ = self.image(flavor, order, reference)
                        self.execute(image)
        if options.reference_only:
            return
        for changed in [False, True]:
            if changed:
                (self.root / 'h.h').write_text(self.header.replace('b[64]', 'b[96]'))
                self.compile('a', ['-O0'])
            warm, _ = self.image('ld', ('b', 'a'), warm=True)
            fresh, _ = self.image('ld', ('b', 'a'), output='fresh/out.exe', incremental=True)
            self.assertEqual(warm.read_bytes(), fresh.read_bytes())
            self.frame_proof(warm)
            self.execute(warm)
            warm, result = self.image('ld', ('b', 'a'), warm=True)
            self.assertIn(b'bald: null-link:', result.stderr)
            self.execute(warm)


if __name__ == '__main__':
    unittest.main()
