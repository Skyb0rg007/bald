#!/usr/bin/env python3
"""F344: independent MEMORY/REGION_ALIAS identities across explicit/input scripts."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile

from reference_lld import reference_lld_dir

binary = Path(sys.argv[1]).absolute()

def text_and_symbols(path):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, names = struct.unpack_from('<HHH', data, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride) for i in range(count)]
    string_section = sections[names]
    strings = data[string_section[4]:string_section[4] + string_section[5]]
    def name(index):
        return strings[index:strings.index(b'\0', index)]
    text = next(section for section in sections if name(section[0]) == b'.text')
    symbols = {}
    for section in sections:
        if section[1] != 2:
            continue
        string_table = sections[section[6]]
        strings2 = data[string_table[4]:string_table[4] + string_table[5]]
        for at in range(section[4], section[4] + section[5], section[9]):
            index, _, _, _, value, _ = struct.unpack_from('<IBBHQQ', data, at)
            symbol = strings2[index:strings2.index(b'\0', index)]
            if symbol in (b'_start', b'value'):
                symbols[symbol] = value
    return text[3], data[text[4]:text[4] + text[5]], symbols

pairs = 0
with tempfile.TemporaryDirectory(prefix='bald-memory-') as directory:
    directory = Path(directory)
    (directory / 'main.s').write_text('''
.globl _start
.text
_start:
  movabs $value,%rdi
  shr $20,%edi
  add $3,%edi
  mov $60,%eax
  syscall
''')
    subprocess.run(['cc', '-c', 'main.s', '-o', 'main.o'], cwd=directory, check=True)
    (directory / 'alias.ld').write_text('REGION_ALIAS("alias", "ram")\n')
    (directory / 'chain.ld').write_text('REGION_ALIAS("chain", "alias")\n')
    (directory / 'collision.ld').write_text('REGION_ALIAS("ram", "ram")\n')
    (directory / 'nested.ld').write_text('INPUT(alias.ld chain.ld)\n')
    (directory / 'noop.ld').write_text('/* no declarations */\n')
    (directory / 'region.ld').write_text('MEMORY { ram(rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 }\n')
    layout = 'SECTIONS { .text : { *(.text) } >ram } value = ORIGIN(ram);\n'
    (directory / 'base.ld').write_text((directory / 'region.ld').read_text() + layout)
    cases = [
        ['-T', 'base.ld', 'alias.ld'], ['alias.ld', '-T', 'base.ld'],
        ['-T', 'base.ld', '-T', 'alias.ld'], ['-T', 'base.ld', 'nested.ld'],
        ['-T', 'base.ld', 'alias.ld', 'chain.ld'],
        ['-T', 'base.ld', 'collision.ld'], ['-T', 'base.ld', '-T', 'collision.ld'],
        ['region.ld', 'alias.ld', '-T', 'layout.ld'],
        ['region.ld', '-T', 'alias.ld', '-T', 'layout.ld'],
        ['region.ld', '-T', 'alias.ld', '-T', 'chain.ld', '-T', 'layout.ld'],
        ['alias.ld', 'region.ld', '-T', 'layout.ld'],
        ['-T', 'base.ld', 'redecl.ld'], ['-T', 'base.ld', '-T', 'redecl.ld'],
        ['redecl.ld', '-T', 'base.ld'],
        ['-T', 'base.ld', 'noop.ld'], ['-T', 'base.ld', 'noop.ld', 'alias.ld'],
    ]
    (directory / 'layout.ld').write_text(layout)
    for program, reference in [('ld', 'ld'), ('ld.lld', str(reference_lld_dir() / 'ld.lld'))]:
        tool = directory / program
        tool.symlink_to(binary)
        for index, args in enumerate(cases):
            for origin in [0x500000, 0x600000]:
                (directory / 'redecl.ld').write_text(f'MEMORY {{ ram(rwx) : ORIGIN = {origin}, LENGTH = 0x20000 }}\n')
                results = []
                for which, linker in [('reference', reference), ('candidate', str(tool))]:
                    output = directory / f'{program}-{index}-{which}'
                    if which == 'reference' or origin == 0x500000:
                        output.unlink(missing_ok=True)
                    previous = output.read_bytes() if output.exists() else None
                    env = dict(os.environ, BALD_CACHE=str(directory / f'cache-{program}-{index}') if which == 'candidate' else 'off')
                    result = subprocess.run([linker, 'main.o', *args, '-o', str(output)], cwd=directory, capture_output=True, env=env)
                    if result.returncode:
                        assert (output.read_bytes() if output.exists() else None) == previous, (program, args, which, result.stderr)
                        results.append((False, None))
                    else:
                        runtime = subprocess.run([str(output)], capture_output=True).returncode
                        results.append((True, (text_and_symbols(output), runtime)))
                        if which == 'candidate':
                            fresh = output.with_name(output.name + '-fresh')
                            subprocess.run([linker, 'main.o', *args, '-o', str(fresh)], cwd=directory, check=True, capture_output=True, env=dict(os.environ, BALD_CACHE='off'))
                            assert fresh.read_bytes() == output.read_bytes(), (program, args, 'retained/fresh mismatch')
                assert results[0] == results[1], (program, args, hex(origin), results)
                pairs += 1
print(f'Cross-script MEMORY: {pairs} differential pairs passed, including retained script edits')
