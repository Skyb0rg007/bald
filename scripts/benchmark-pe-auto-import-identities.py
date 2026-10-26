#!/usr/bin/env python3
"""One counted production-link pair for existing ASCII auto-import and PE guard."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from correctness_pe_image import Pe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    binaries = {}
    for role in ['baseline', 'candidate']:
        directory = root / role
        directory.mkdir()
        binary = getattr(args, role).resolve()
        (directory/'lld-link').symlink_to(binary)
        binaries[role] = directory/'lld-link'
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    env = dict(os.environ, BALD_CACHE='off')
    if not shutil.which('valgrind'):
        env['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'
    def run(argv):
        result = subprocess.run(list(map(str, argv)), env=env, capture_output=True, timeout=120)
        assert result.returncode == 0, (argv, result.stderr.decode(errors='replace'))
    definition, library = root/'provider.def', root/'provider.lib'
    definition.write_text('LIBRARY provider.dll\nEXPORTS\ndabcdefg DATA\n')
    run(['llvm-dlltool', '-m', 'i386:x86-64', '-d', definition, '-l', library])
    common = ['/entry:entry', '/subsystem:console', '/opt:noref,noicf', '/timestamp:0']
    output = root/'out.exe'
    evidence = {}
    for workload in ['ascii-auto-import', 'ordinary-pe']:
        source = root/(workload+'.s')
        body = '.text\n.globl entry\nentry:ret\n.data\n'
        if workload == 'ascii-auto-import':
            body += ('.text\n.globl _pei386_runtime_relocator\n_pei386_runtime_relocator:ret\n.data\n'
                     '.quad __RUNTIME_PSEUDO_RELOC_LIST__\n.quad __RUNTIME_PSEUDO_RELOC_LIST_END__\n'
                     '.rept 128\n.quad dabcdefg+12\n.endr\n')
        body += '.zero 65536\n'
        source.write_text(body)
        obj = source.with_suffix('.obj')
        run(['clang', '-target', 'x86_64-windows-msvc', '-c', source, '-o', obj])
        inputs = [obj, library, '/lldmingw'] if workload == 'ascii-auto-import' else [obj]
        rows = {}
        for role, binary in binaries.items():
            profile = root/(workload+'-'+role+'.callgrind')
            argv = [binary, '--no-fork', '--threads=1', *common, *inputs, '/out:'+str(output)]
            run([valgrind, '--tool=callgrind', '--read-inline-info=no',
                 '--callgrind-out-file='+str(profile), *argv])
            count = int(next(row.split()[1] for row in profile.read_text().splitlines() if row.startswith('summary:')))
            pe = Pe(output)
            if workload == 'ascii-auto-import':
                data = pe.sections[b'.data'][1]
                begin, end = pe.integer(data)-pe.base, pe.integer(data+8)-pe.base
                assert bytes(pe.memory[begin:begin+12]) == struct.pack('<III', 0, 0, 1)
                assert end-begin == 12+128*12
                imports = pe.imports()
                pe.rebase(0x230000)
                provider = pe.base+0x90000
                for slot in imports:
                    assert imports[slot] == ('provider.dll', 'dabcdefg')
                    pe.memory[slot:slot+8] = provider.to_bytes(8, 'little')
                for index, at in enumerate(range(begin+12, end, 12)):
                    slot, site, bits = struct.unpack_from('<III', pe.memory, at)
                    assert (site, bits) == (data+16+index*8, 64)
                    value = (pe.integer(site) + pe.integer(slot) - (pe.base+slot)) % (1 << bits)
                    assert value == provider+12
            rows[role] = dict(instructions=count, output_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),
                              binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), argv=list(map(str, argv)))
        assert rows['baseline']['output_sha256'] == rows['candidate']['output_sha256'], rows
        rows['ratio'] = rows['candidate']['instructions'] / rows['baseline']['instructions']
        evidence[workload] = rows
    (root/'evidence.json').write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    main()
