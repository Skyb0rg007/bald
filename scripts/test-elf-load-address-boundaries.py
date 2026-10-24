#!/usr/bin/env -S uv run --managed-python --script
"""F21: inclusive last-byte load addresses and bounded invalid neighbors."""
import os
from pathlib import Path
try:
    import resource
except ImportError:
    resource = None
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')
LLD = reference_lld('ld.lld')


def limits():
    for key, value in [(resource.RLIMIT_AS, 2 << 30), (resource.RLIMIT_FSIZE, 16 << 20),
                       (resource.RLIMIT_CPU, 5), (resource.RLIMIT_CORE, 0)]:
        resource.setrlimit(key, (value, value))


def decode(path):
    data = path.read_bytes()
    assert data[:4] == b'\x7fELF' and data[5] == 1
    wide = data[4] == 2
    if wide:
        phoff, shoff = struct.unpack_from('<QQ', data, 32)
        phsize, phnum, shsize, shnum, shstr = struct.unpack_from('<5H', data, 54)
        sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize)
                    for i in range(shnum)]
    else:
        phoff, shoff = struct.unpack_from('<II', data, 28)
        phsize, phnum, shsize, shnum, shstr = struct.unpack_from('<5H', data, 42)
        sections = [struct.unpack_from('<10I', data, shoff + i * shsize)
                    for i in range(shnum)]
    strings = sections[shstr]
    names = data[strings[4]:strings[4] + strings[5]]
    section = next(s for s in sections if names[s[0]:names.index(0, s[0])] == b'.a')
    loads = []
    for i in range(phnum):
        at = phoff + i * phsize
        if wide:
            kind, flags, offset, vma, lma, filesz, memsz, align = struct.unpack_from('<II6Q', data, at)
        else:
            kind, offset, vma, lma, filesz, memsz, flags, align = struct.unpack_from('<8I', data, at)
        if kind == 1 and vma <= section[3] < vma + memsz:
            delta = section[3] - vma
            loads.append((lma + delta, max(0, filesz - delta), memsz - delta, flags))
    assert len(loads) == 1, loads
    payload = b'' if section[1] == 8 else data[section[4]:section[4] + section[5]]
    return (section[1], section[2], section[3], section[5], section[8], payload, loads[0])


@unittest.skipUnless(resource is not None and sys.platform == 'linux' and os.uname().machine == 'x86_64',
                     'Linux x86-64 assembler and resource limits required')
class LoadAddresses(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-load-address-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'a.s').write_text('.text\n.globl _start\n_start: ret\n')

    def tool(self, args, env=None):
        result = subprocess.run(list(map(str, args)), cwd=self.root,
            env=env or dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS=''),
            capture_output=True, text=True, timeout=10, preexec_fn=limits)
        self.assertNotIn('panicked', result.stderr)
        self.assertNotIn('memory allocation', result.stderr)
        self.assertGreaterEqual(result.returncode, 0, result.stderr)
        return result

    def link(self, linker, bits, success, workers=None, cache='0'):
        flags = ['--no-fork', f'--threads={workers}'] if workers else []
        emulation = ['-m', 'elf_i386'] if bits == 32 else []
        result = self.tool([linker, *flags, *emulation, '-T', 'script.ld', 'a.o', '-o', 'out'],
            dict(os.environ, BALD_CACHE=cache, DEBUGINFOD_URLS=''))
        self.assertEqual(result.returncode == 0, success, (bits, linker, result.stderr))
        return decode(self.root / 'out') if success else None

    def test_load_ranges_and_invalid_neighbors(self):
        observations = 0
        for bits in [32, 64]:
            for declared in [False, True]:
                for nobits in [False, True]:
                    for size in [2, 8, 16, 4096]:
                        source = '.text\n.globl _start\n_start: ret\n'
                        source += '.section .seed,"aw",@' + ('nobits' if nobits else 'progbits') + '\n'
                        source += f'.zero {size}\n' if nobits else f'.byte 0x31\n.zero {size - 1}\n'
                        (self.root / 'a.s').write_text(source)
                        self.assertEqual(self.tool(['as', *(['--32'] if bits == 32 else []),
                                                   'a.s', '-o', 'a.o']).returncode, 0)
                        for displacement in [-1, 0, 1]:
                            lma = (1 << bits) - size + displacement
                            prefix = 'PHDRS { data PT_LOAD; } ' if declared else ''
                            kind = '(NOLOAD)' if nobits else ''
                            body = '*(.seed)'
                            membership = ':data' if declared else ''
                            (self.root / 'script.ld').write_text(prefix + 'SECTIONS { '
                                f'.a 0x10000 {kind} : AT({lma}) {{ {body} }} {membership} '
                                '/DISCARD/ : { *(.text) } }')
                            valid = displacement <= 0
                            with self.subTest(bits=bits, declared=declared, nobits=nobits,
                                              size=size, displacement=displacement):
                                expected = self.link(GNU, bits, valid)
                                if valid:
                                    lld = self.link(LLD, bits, True)
                                    # LLD can include explicit NOBITS in p_filesz;
                                    # compare the address contract independently.
                                    self.assertEqual(lld[:6], expected[:6])
                                    self.assertEqual((lld[6][0], *lld[6][2:]),
                                                     (expected[6][0], *expected[6][2:]))
                                # LLD 23 accepts overflowing LMAs. GNU policy rejects them;
                                # preserve that rejection rather than serializing wrapped ranges.
                                for path in self.root.glob('cache*'): path.unlink()
                                for workers, cache in [(1, '0'), (4, '0'), (1, 'cache'), (1, 'cache')]:
                                    observed = self.link(BINARY, bits, valid, workers, cache)
                                    if valid:
                                        self.assertEqual(observed, expected)
                                    observations += 1
        print(f'validated {observations} candidate links across 96 boundary fixtures')

    def test_relro_repacking_with_last_byte_at_target_limit(self):
        for bits in [32, 64]:
            for alignment in [8, 4096, 8192, 8]:
                source = ('.text\n.globl _start\n_start: ret\n'
                          f'.section .data.rel.ro,"aw",@progbits\n.balign {alignment}\n.byte 7\n'
                          '.section .seed,"aw",@progbits\n.byte 0x12,0x34,0x56,0x78\n')
                (self.root / 'a.s').write_text(source)
                self.assertEqual(self.tool(['as', *(['--32'] if bits == 32 else []),
                                           'a.s', '-o', 'a.o']).returncode, 0)
                for displacement in [0, 1]:
                    lma = (1 << bits) - 4 + displacement
                    (self.root / 'script.ld').write_text('SECTIONS { .text 0x10000 : { *(.text) } '
                        '. = DATA_SEGMENT_ALIGN(4096,4096); '
                        '.data.rel.ro : { *(.data.rel.ro) } '
                        '. = DATA_SEGMENT_RELRO_END(0,.); '
                        f'.a : AT({lma}) {{ *(.seed) }} '
                        '. = DATA_SEGMENT_END(.); }')
                    valid = displacement == 0
                    expected = self.link(GNU, bits, valid)
                    for cache in ['0', 'combined-cache', 'combined-cache']:
                        self.assertEqual(self.link(BINARY, bits, valid, 1, cache), expected,
                                         (bits, alignment, displacement, cache))


if __name__ == '__main__':
    unittest.main()
