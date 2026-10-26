#!/usr/bin/env python3
"""Fresh-link reference matrices for target spelling and MEMORY/PHDRS names."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def elf(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    phoff, shoff = struct.unpack_from('<QQ', data, 32)
    phsize, phnum, shsize, shnum, stridx = struct.unpack_from('<HHHHH', data, 54)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize)
               for i in range(shnum)]
    names = headers[stridx]
    strings = data[names[4]:names[4] + names[5]]
    sections = {}
    for h in headers:
        name = strings[h[0]:].split(b'\0')[0].decode('ascii')
        if name in ['.text', '.probe']:
            sections[name] = {'address': h[3], 'size': h[5],
                              'bytes': data[h[4]:h[4] + h[5]].hex()}
    return {'entry': struct.unpack_from('<Q', data, 24)[0],
            'machine': struct.unpack_from('<H', data, 18)[0],
            'sections': sections,
            'loads': [list(struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize))
                      for i in range(phnum)
                      if struct.unpack_from('<I', data, phoff + i * phsize)[0] == 1]}


def cases(suite):
    base = b'SECTIONS { . = 0x400000; .text : { *(.text) } }'
    if suite == 'targets':
        for directive, values in [
            ('OUTPUT_FORMAT', ['elf64-x86-64', 'elf64-x86-64-unknown',
                               'not-a-real-elf64-x86-64-target', 'elf64-x86-64-junk']),
            ('OUTPUT_ARCH', ['i386:x86-64', 'not-a-real-x86-64-target',
                             'i386:x86-64-junk', 'fake_x86_64'])]:
            for value in values:
                yield directive + ':' + value, directive.encode() + b'(' + value.encode() + b') ' + base
    else:
        for name in [b'ram', 'région'.encode(), 'r\ufffd'.encode(), b'r\xff', b'r\xfe']:
            quoted = b'"' + name + b'"'
            for family in ['memory', 'alias', 'phdr']:
                if family == 'memory':
                    script = (b'MEMORY { ' + quoted + b' : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                              b'SECTIONS { .text : { *(.text) } > ' + quoted +
                              b' .probe : { QUAD(ORIGIN(' + quoted + b')); QUAD(LENGTH(' + quoted + b')); } > ' + quoted + b' }')
                elif family == 'alias':
                    script = (b'MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                              b'REGION_ALIAS(' + quoted + b', ram) '
                              b'SECTIONS { .text : { *(.text) } > ' + quoted + b' }')
                    if name == b'ram':
                        script = script.replace(b'REGION_ALIAS("ram", ram)', b'REGION_ALIAS("alias", ram)').replace(b'> "ram"', b'> "alias"')
                else:
                    script = (b'PHDRS { ' + quoted + b' PT_LOAD FLAGS(5); } '
                              b'SECTIONS { . = 0x400000; .text : { *(.text) } : ' + quoted + b' }')
                yield family + ':' + name.hex(), script


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--build-source', required=True)
    p.add_argument('--suite', choices=['targets', 'identifiers'], required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    candidate = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.resolve()}
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-script-identifiers-') as tmp:
        work = Path(tmp)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        assembled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert assembled.returncode == 0, assembled.stderr
        for mode in (['gnu', 'lld'] if args.suite == 'targets' else ['gnu']):
            for route in ['direct', 'include']:
                for name, script in cases(args.suite):
                    (work / 'body.ld').write_bytes(script)
                    outer = script if route == 'direct' else b'INCLUDE "' + os.fsencode(work / 'body.ld') + b'"'
                    (work / 'layout.ld').write_bytes(outer)
                    row = {'mode': mode, 'route': route, 'case': name,
                           'script_hex': script.hex(), 'outer_script_hex': outer.hex()}
                    for who, linker in [('reference', refs[mode]),
                                        ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / who
                        out.unlink(missing_ok=True)
                        command = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                        result = run(command)
                        record = {'command': list(map(str, command)), 'returncode': result.returncode,
                                  'stderr_hex': result.stderr.hex(), 'output_exists': out.exists()}
                        if result.returncode == 0:
                            record['elf'] = elf(out.read_bytes())
                            if name.startswith('memory:'):
                                assert record['elf']['sections']['.probe']['bytes'] == '00004000000000000000010000000000'
                            if name.startswith('phdr:'):
                                assert len(record['elf']['loads']) == 1
                                assert record['elf']['loads'][0][1] == 5
                            record['native_exit'] = run([out]).returncode
                            assert record['native_exit'] == 7
                        else:
                            assert not out.exists()
                        row[who] = record
                    # LOAD file offsets vary with linker layout; compare independent payload/entry semantics.
                    row['matches'] = (row['reference']['returncode'] == row['candidate']['returncode']
                                      and all(row['reference'].get('elf', {}).get(k) == row['candidate'].get('elf', {}).get(k)
                                              for k in ['entry', 'machine', 'sections']))
                    rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly, 'suite': args.suite,
              'tools': {str(path): {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                   'version': run([path, '--version']).stdout.decode().splitlines()[0]}
                        for path in refs.values()}, 'rows': rows,
              'pairs': len(rows), 'mismatches': sum(not row['matches'] for row in rows)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['pairs']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
