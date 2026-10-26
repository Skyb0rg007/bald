#!/usr/bin/env python3
"""Compare MEMORY/PHDRS name bytes and quoting against GNU ld and LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=30,
                          env={**os.environ, 'BALD_CACHE': '0'})


def decode(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    phoff, shoff = struct.unpack_from('<QQ', data, 32)
    phsize, phnum, shsize, shnum, names_index = struct.unpack_from('<HHHHH', data, 54)
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize)
                for i in range(shnum)]
    names = sections[names_index]
    strings = data[names[4]:names[4] + names[5]]
    text = next(sh for sh in sections
                if strings[sh[0]:].split(b'\0', 1)[0] == b'.text')
    loads = []
    for i in range(phnum):
        ty, flags, offset, va, pa, filesz, memsz, align = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + i * phsize)
        if ty == 1 and va <= text[3] and text[3] + text[5] <= va + memsz:
            assert data[offset + text[3] - va:offset + text[3] - va + text[5]] == data[text[4]:text[4] + text[5]]
            loads.append(flags)
    return {'text_address': text[3], 'text_size': text[5],
            'text_hex': data[text[4]:text[4] + text[5]].hex(),
            'load_flags': sorted(loads)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate, lld = args.bald.resolve(), args.lld.absolute()
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-region-phdr-names-') as directory:
        work = Path(directory)
        for mode in ['ld', 'ld.lld']:
            (work / mode).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        variants = [('ascii', b'ram'), ('unicode', 'ramé'.encode()),
                    ('replacement', 'ram�'.encode()), ('ff', b'ram\xff'),
                    ('fe', b'ram\xfe'), ('unpaired', b'ram\xc3')]
        for kind in ['memory', 'phdr']:
            for mode in ['gnu', 'lld']:
                for label, name in variants + ([('collision', b'ram')] if kind == 'memory' else []):
                    # Raw bytes are tested quoted. ASCII also isolates the
                    # declaration/reference quote rules without encoding effects.
                    if label == 'ascii':
                        forms = [(False, False), (True, False), (False, True), (True, True)]
                    elif label == 'collision':
                        forms = [(False, False), (False, True)]
                    else:
                        forms = [(True, True)]
                    for decl_quote, use_quote in forms:
                        decl = b'"' + name + b'"' if decl_quote else name
                        use = b'"' + name + b'"' if use_quote else name
                        if kind == 'memory':
                            script = (b'MEMORY { ' + decl + b' (rx) : ORIGIN = 0x400000, LENGTH = 0x1000 } '
                                      b'SECTIONS { .text : { *(.text) } > ' + use + b' }')
                        else:
                            script = (b'PHDRS { ' + decl + b' PT_LOAD FLAGS(5); } '
                                      b'SECTIONS { . = 0x400000; .text : { *(.text) } : ' + use + b' }')
                        if label == 'collision':
                            script = (b'MEMORY { ram (rx) : ORIGIN = 0x400000, LENGTH = 0x1000 '
                                      b'"ram" (rx) : ORIGIN = 0x500000, LENGTH = 0x1000 } '
                                      b'SECTIONS { .text : { *(.text) } > ' + use + b' }')
                        for route in ['direct', 'include']:
                            (work / 'body.ld').write_bytes(script)
                            outer = script if route == 'direct' else b'INCLUDE "' + os.fsencode(work / 'body.ld') + b'"'
                            (work / 'layout.ld').write_bytes(outer)
                            row = {'kind': kind, 'mode': mode, 'name': label,
                                   'declaration_quoted': decl_quote, 'reference_quoted': use_quote,
                                   'route': route, 'script_hex': script.hex(),
                                   'outer_script_hex': outer.hex()}
                            for actor, linker in [('reference', Path('/usr/bin/ld') if mode == 'gnu' else lld),
                                                  ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                                out = work / actor
                                out.unlink(missing_ok=True)
                                command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                                linked = run(command)
                                rec = {'command': list(map(str, command)), 'returncode': linked.returncode,
                                       'stderr_hex': linked.stderr.hex(), 'output_exists': out.exists()}
                                if linked.returncode == 0:
                                    rec['elf'] = decode(out.read_bytes())
                                    rec['native_exit'] = run([out]).returncode
                                    assert rec['native_exit'] == 7, rec
                                else:
                                    assert not out.exists(), rec
                                row[actor] = rec
                            row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                                 for k in ['returncode', 'elf', 'native_exit'])
                            rows.append(row)
    report = {'build_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'assembly': assembly, 'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'tools': {str(p): {'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
                                 'version': run([p, '--version']).stdout.decode().splitlines()[0]}
                        for p in [Path('/usr/bin/ld'), lld]},
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
