#!/usr/bin/env -S uv run --managed-python --script
"""GNU RELRO backwards packing, explicit-padding rollback and offset controls."""
import itertools
import os
import platform
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')


def decoded(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    table = struct.unpack_from('<Q', data, 40)[0]
    width, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + width * i) for i in range(count)]
    h = headers[strings]
    names = data[h[4]:h[4] + h[5]]
    def text(pool, offset): return pool[offset:pool.index(0, offset)].decode()
    sections = {text(names, h[0]): h for h in headers}
    symtab = sections['.symtab']
    strings = headers[symtab[6]]
    pool = data[strings[4]:strings[4] + strings[5]]
    symbols = {}
    for pos in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
        name, _, _, _, value, _ = struct.unpack_from('<IBBHQQ', data, pos)
        symbols[text(pool, name)] = value
    result = {'symbols': {n: symbols[n] for n in ['value', '_start', 'datum']}}
    for name in ['.text', '.data', '.tail', '.tbss']:
        if name not in sections: continue
        h = sections[name]
        result[name] = (h[3], h[5], h[8], data[h[4]:h[4] + h[5]] if h[1] != 8 else b'')
    return result


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires native x86-64 GNU as/ld')
class RelroPacking(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-relro-packing-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')

    def tool(self, args, env=None):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=env or self.env,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, f'{args}: {result.stderr}')
        return result

    def object(self, text_align, data_align, size, extra=''):
        (self.root / 'in.s').write_text(
            f'.text\n.balign {text_align}\n.globl _start\n_start: ret\n'
            f'.data\n.balign {data_align}\n.globl datum\ndatum: .fill {size},1,77\n'
            + extra + '\n.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'in.s', '-o', 'in.o'])

    def compare(self, script, warm=False):
        (self.root / 'script.ld').write_text(script)
        flags = ['-T', 'script.ld', 'in.o', '-o', 'out']
        self.tool([GNU, *flags])
        expected = decoded(self.root / 'out')
        for workers in [1, 4]:
            self.tool([BINARY, '--no-fork', f'--threads={workers}', *flags])
            self.assertEqual(decoded(self.root / 'out'), expected)
        if warm:
            env = dict(self.env, BALD_CACHE=str(self.root / 'cache'))
            for _ in range(2):
                self.tool([BINARY, '--no-fork', '--threads=1', *flags], env=env)
                self.assertEqual(decoded(self.root / 'out'), expected)

    def test_mixed_alignment_and_explicit_padding(self):
        for ta, da, gap, tail, size, (page, common), dot in itertools.product(
                [1, 4, 16], [1, 8, 32], [0, 3], [0, 5], [1, 17],
                [(3, 3), (24, 12), (4096, 4096), (6000, 4096)], [0x10003, 0x10013]):
            with self.subTest(text=ta, data=da, gap=gap, tail=tail, size=size, page=page, dot=dot):
                self.object(ta, da, size)
                self.compare(f'SECTIONS {{ . = {dot}; . = DATA_SEGMENT_ALIGN({page},{common}); '
                    'value = .; .text : { *(.text) } ' + f'. += {gap}; '
                    '.data : { *(.data) } ' + f'. += {tail}; '
                    '. = DATA_SEGMENT_RELRO_END(0,.); . = DATA_SEGMENT_END(.); }')

    def test_partial_tail_and_tls_nobits(self):
        for offset, tls, fixed in itertools.product([0, 8, 24], [False, True], [False, True]):
            with self.subTest(offset=offset, tls=tls, fixed=fixed):
                extra = '.section .tail,"aw",@progbits\n.balign 8\n.fill 64,1,91\n'
                if tls: extra += '.section .tbss,"awT",@nobits\n.balign 32\n.zero 48\n'
                self.object(4, 8, 17, extra)
                address = '0x12000' if fixed else ''
                self.compare('SECTIONS { . = 0x10003; . = DATA_SEGMENT_ALIGN(4096,4096); '
                    'value = .; .text : { *(.text) } ' + f'.data {address} : {{ *(.data) }} '
                    '.tbss : { *(.tbss) } ' + f'. = DATA_SEGMENT_RELRO_END({offset},.); '
                    '.tail : { *(.tail) } . = DATA_SEGMENT_END(.); }', warm=True)


if __name__ == '__main__':
    unittest.main()
