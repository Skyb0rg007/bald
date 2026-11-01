#!/usr/bin/env python3
"""F74-R1/F261: real CodeView constants and response-file input identity."""
import itertools
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import require_gnu_ld

BINARY = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('lld-link'))
SEPARATORS = [' ', '\t', '\n', '\r', '\v', '\f']


def streams(path):
    """Read MSF 7 pages independently of Bald's PDB reader."""
    data = path.read_bytes()
    assert data.startswith(b'Microsoft C/C++ MSF 7.00')
    block, _, _, directory_size, _, block_map = struct.unpack_from('<6I', data, 32)
    def pages(numbers):
        return b''.join(data[n * block:(n + 1) * block] for n in numbers)
    count = (directory_size + block - 1) // block
    directory = pages(struct.unpack_from(f'<{count}I', data, block_map * block))[:directory_size]
    count = struct.unpack_from('<I', directory)[0]
    sizes = struct.unpack_from(f'<{count}I', directory, 4)
    cursor = 4 + 4 * count
    result = []
    for size in sizes:
        if size == 0xffffffff:
            result.append(b'')
            continue
        count = (size + block - 1) // block
        numbers = struct.unpack_from(f'<{count}I', directory, cursor)
        cursor += 4 * count
        result.append(pages(numbers)[:size])
    return result


class Findings(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-new-findings-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = dict(os.environ, BALD_CACHE='0')
        self.env.pop('LINK', None)
        self.env.pop('_LINK_', None)

    def run_tool(self, command, env=None, success=True):
        result = subprocess.run(list(map(str, command)), cwd=self.root,
                                env=env or self.env, capture_output=True, text=True, timeout=60)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def object(self, name, source, target='x86_64-windows-msvc'):
        path = self.root / (name + '.s')
        path.write_text(source)
        obj = path.with_suffix('.obj')
        self.run_tool(['clang', '-target', target, '-c', path, '-o', obj])
        return obj

    @unittest.skipUnless(os.name == 'posix', 'control-byte filenames require a POSIX host')
    def test_windows_reference_separators_decoding_nesting_environment_and_process_modes(self):
        obj = self.object('entry', '.text\n.globl main\nmain: ret\n')
        flags = ['/entry:main', '/subsystem:console', '/nodefaultlib',
                 '/out:' + str(self.root / 'image.exe')]
        def link(tokens, expected, injected=None):
            for binary, extra in [(LLD, []), (BINARY, ['--no-fork']), (BINARY, [])]:
                flavor = [] if binary == LLD else ['-flavor', 'link']
                environment = dict(self.env)
                if injected:
                    environment[injected[0]] = injected[1]
                result = self.run_tool([binary, *flavor, *extra, *flags, *tokens],
                                       env=environment, success=False)
                self.assertEqual(result.returncode == 0, expected,
                                 f'{binary}: {tokens!r}/{injected!r}\n{result.stderr}')
                if expected:
                    self.assertEqual((self.root / 'image.exe').read_bytes()[:2], b'MZ')
        for separator, quoted, encoding, nested in itertools.product(
                SEPARATORS, [False, True], ['utf-8', 'utf-8-sig', 'utf-16-le', 'utf-16-be'],
                [False, True]):
            filename = self.root / ('input' + separator + 'λ.obj')
            filename.write_bytes(obj.read_bytes())
            token = '"' + str(filename) + '"' if quoted else str(filename)
            payload = token.encode(encoding)
            if encoding == 'utf-16-le':
                payload = b'\xff\xfe' + payload
            if encoding == 'utf-16-be':
                payload = b'\xfe\xff' + payload
            inner = self.root / 'inner.rsp'
            inner.write_bytes(payload)
            outer = self.root / 'outer.rsp'
            outer.write_text('@"' + str(inner) + '"')
            with self.subTest(separator=repr(separator), quoted=quoted, encoding=encoding, nested=nested):
                link(['@' + str(outer if nested else inner)], quoted or separator in '\v\f')
        for variable, separator, quoted in itertools.product(['LINK', '_LINK_'], SEPARATORS, [False, True]):
            filename = self.root / ('input' + separator + 'λ.obj')
            token = '"' + str(filename) + '"' if quoted else str(filename)
            with self.subTest(variable=variable, separator=repr(separator), quoted=quoted):
                link([], quoted or separator in '\v\f', (variable, token))

    @unittest.skipUnless(os.name == 'posix', 'control-byte filenames require a POSIX host')
    def test_gnu_separators_and_escapes_keep_their_own_reference_policy(self):
        require_gnu_ld(self)
        obj = self.object('elf', '.text\n.globl _start\n_start: ret\n', 'x86_64-linux-gnu')
        for separator, form in itertools.product(SEPARATORS, ['plain', 'quoted', 'escaped']):
            filename = self.root / ('input' + separator + 'λ.o')
            filename.write_bytes(obj.read_bytes())
            token = str(filename)
            if form == 'quoted':
                token = '"' + token + '"'
            elif form == 'escaped':
                token = token.replace(separator, '\\' + separator)
            response = self.root / 'gnu.rsp'
            response.write_text(token)
            # The default GNU frontend uses GNU's response grammar; an
            # explicit -flavor gnu selects LLVM's POSIX response grammar.
            for reference, flavor in [('ld', []), (str(reference_lld('ld.lld')), ['-flavor', 'gnu'])]:
                expected = form != 'plain' or (bool(flavor) and separator in '\v\f')
                if not flavor and separator == '\n' and form == 'escaped':
                    gnu = self.run_tool(['ld', '-o', self.root/'gnu-image', '@'+str(response)], success=False)
                    self.assertNotEqual(gnu.returncode, 0)
                    # Bald retains LLVM's escaped-newline policy in both frontends.
                    reference = str(reference_lld('ld.lld'))
                for binary in [reference, BINARY]:
                    command = [binary, *(flavor if binary == BINARY else []),
                               '-o', self.root / 'elf-image', '@' + str(response)]
                    result = self.run_tool(command, success=False)
                    self.assertEqual(result.returncode == 0, expected,
                                     f'{separator!r}/{form}/{binary}/{flavor}: {result.stderr}')

    def test_real16_constants_survive_actual_pdb_links_and_retained_value_edits(self):
        for arch in ['x86_64', 'i686', 'aarch64']:
            for leaf, ty, values in [(0x801c, 0x46, [0x3c00, 0x4000, 0x3c00]),
                                      (0x8001, 0x11, [42, 43, 42])]:
                name = 'half' if leaf == 0x801c else 'integer'
                for value in values:
                    prefix = '_' if arch == 'i686' else ''
                    source = (f'.text\n.globl {prefix}main\n{prefix}main: ret\n'
                        '.section .debug$S,"dr"\n.long 4\n.long 0xf1\n.long finish-symbols\nsymbols:\n'
                        'constant:\n.short end_constant-constant-2\n.short 0x1107\n'
                        f'.long {ty}\n.short {leaf}\n.short {value}\n.asciz "{name}"\n'
                        '.p2align 2\nend_constant:\nfinish:\n')
                    obj = self.object('constant', source, arch + '-windows-msvc')
                    for cached in [True, False]:
                        environment = dict(self.env, BALD_CACHE=str(self.root / ('cache-' + arch)) if cached else '0')
                        pdb = self.root / 'constant.pdb'
                        self.run_tool([BINARY, '-flavor', 'link', '--no-fork', '--threads=1',
                            '/entry:main', '/subsystem:console', '/nodefaultlib', '/safeseh:no', '/debug:full',
                            '/incremental', '/opt:noref,noicf', '/pdb:' + str(pdb),
                            '/out:' + str(self.root / 'constant.exe'), obj], env=environment)
                        contents = streams(pdb)
                        records = contents[struct.unpack_from('<H', contents[3], 20)[0]]
                        found = []
                        cursor = 0
                        while cursor < len(records):
                            size, kind = struct.unpack_from('<HH', records, cursor)
                            record = records[cursor:cursor + size + 2]
                            self.assertGreaterEqual(size, 2)
                            if kind == 0x1107:
                                found.append((struct.unpack_from('<IHH', record, 4),
                                              record[12:record.index(0, 12)]))
                            cursor += size + 2
                        self.assertEqual(found, [((ty, leaf, value), name.encode())])
                if leaf == 0x8001:
                    # LLVM's REAL16 symbol-name reader crashes on this supported
                    # wire leaf; use its independently supported integer control.
                    self.run_tool([LLD, '/entry:main', '/subsystem:console', '/nodefaultlib', '/safeseh:no',
                                   '/debug:full', '/pdb:' + str(self.root / 'reference.pdb'),
                                   '/out:' + str(self.root / 'reference.exe'), obj])


if __name__ == '__main__':
    unittest.main()
