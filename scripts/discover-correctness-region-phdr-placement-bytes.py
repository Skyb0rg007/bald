#!/usr/bin/env python3
"""GNU full-link discovery matrix for region and program-header name bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess


def run(argv, cwd):
    argv = list(map(str, argv))
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE='0'))
    return dict(argv=argv, status=p.returncode,
                stdout=p.stdout.decode(errors='backslashreplace'),
                stderr=p.stderr.decode(errors='backslashreplace'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def elf(path):
    b = path.read_bytes()
    entry, phoff = struct.unpack_from('<QQ', b, 24)
    stride, count = struct.unpack_from('<HH', b, 54)
    phdrs = [struct.unpack_from('<IIQQQQQQ', b, phoff + i * stride)
             for i in range(count)]
    shoff = struct.unpack_from('<Q', b, 40)[0]
    stride, count, names = struct.unpack_from('<HHH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i * stride)
               for i in range(count)]
    strings_header = headers[names]
    strings = b[strings_header[4]:strings_header[4] + strings_header[5]]
    sections = {}
    for h in headers:
        name = strings[h[0]:].split(b'\0', 1)[0]
        if name in (b'.text', b'.data'):
            loads = [p for p in phdrs if p[0] == 1 and p[3] <= h[3]
                     and h[3] + h[5] <= p[3] + p[6]]
            assert len(loads) == 1, (name, loads)
            load = loads[0]
            sections[name.decode()] = dict(address=h[3], size=h[5],
                                           bytes=b[h[4]:h[4]+h[5]].hex(),
                                           lma=load[4] + h[3] - load[3])
    return dict(entry=entry, phdrs=phdrs, sections=sections)


def script_for(family, name):
    q = b'"' + name + b'"'
    if family == 'phdr':
        return (b'PHDRS { ' + q + b' PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); } '
                b'SECTIONS { . = 0x400000; .text : { *(.text) } : ' + q +
                b' . = 0x410000; .data : { *(.data) } :data }\n')
    if family == 'alias':
        declarations = (b'MEMORY { base (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 } '
                        b'REGION_ALIAS(' + q + b', base) ')
    else:
        declarations = b'MEMORY { ' + q + b' (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 } '
    if family == 'query':
        layout = (b'. = ORIGIN(' + q + b'); .text : { *(.text) } '
                  b'. = ORIGIN(' + q + b') + LENGTH(' + q + b') / 2; '
                  b'.data : { *(.data) }')
    elif family == 'lma':
        declarations = b'MEMORY { run (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 ' + q + b' : ORIGIN = 0x800000, LENGTH = 0x20000 } '
        layout = b'.text : { *(.text) } >run AT> ' + q + b' .data : { *(.data) } >run AT> ' + q
    else:
        layout = b'.text : { *(.text) } > ' + q + b' .data : { *(.data) } > ' + q
    return declarations + b'SECTIONS { ' + layout + b' }\n'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--family', choices=('region', 'phdr'), required=True)
    p.add_argument('--gnu', type=Path, default=Path('/usr/bin/ld'))
    p.add_argument('--source', required=True)
    args = p.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    driver = root / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    asm = b'.global _start\n.text\n_start: mov $60,%eax; mov payload(%rip),%edi; syscall\n.data\npayload: .long 7\n'
    (root / 'input.s').write_bytes(asm)
    assembled = run(['/usr/bin/as', '--64', 'input.s', '-o', 'input.o'], root)
    assert assembled['status'] == 0, assembled
    names = {'ascii': b'plain', 'unicode': 'café'.encode(),
             'replacement': 'raw�'.encode(), 'raw-ff': b'raw\xff',
             'raw-c3': b'raw\xc3'}
    families = ['phdr'] if args.family == 'phdr' else ['region', 'query', 'alias', 'lma']
    rows = []
    for family in families:
        for name_id, name in names.items():
            routes = ('explicit', 'include') if family in ('phdr', 'lma') else ('explicit', 'positional', 'include')
            for route in routes:
                text = script_for(family, name)
                (root / 'body.ld').write_bytes(text)
                (root / 'outer.ld').write_bytes(b'INCLUDE body.ld\n')
                row = dict(family=family, name=name_id, name_hex=name.hex(),
                           route=route, script_hex=text.hex())
                for tool, ld in [('reference', args.gnu.resolve()), ('candidate', driver)]:
                    output = root / (tool + '.out')
                    output.unlink(missing_ok=True)
                    script = ['body.ld'] if route == 'positional' else ['-T', 'outer.ld' if route == 'include' else 'body.ld']
                    result = run([ld, '--build-id=none', '-e', '_start', 'input.o', *script, '-o', output], root)
                    result['published'] = output.exists()
                    if result['status'] == 0:
                        result['elf'] = elf(output)
                        result['execution'] = run([output], root)
                        assert result['execution']['status'] == 7, result
                    row[tool] = result
                ref, cand = row['reference'], row['candidate']
                assert ref['status'] == 0, row
                row['discrepancy'] = cand['status'] != 0 or cand.get('elf') != ref['elf']
                # Header layout can differ. Compare the actual input sections'
                # bytes, VMAs/LMAs and entry; PHDR fixtures also compare flags.
                if cand['status'] == 0:
                    signature = lambda r: (r['elf']['entry'], r['elf']['sections'],
                                           [h[1] for h in r['elf']['phdrs'] if h[0] == 1] if family == 'phdr' else None)
                    row['discrepancy'] = signature(cand) != signature(ref)
                rows.append(row)
    report = dict(source=args.source, family=args.family,
                  tools={str(path): dict(sha256=digest(path), version=run([path, '--version'], root))
                         for path in (binary, args.gnu.resolve(), Path('/usr/bin/as'))},
                  assembly_hex=asm.hex(), assembled=assembled, rows=rows)
    (root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(pairs=len(rows), discrepancies=sum(r['discrepancy'] for r in rows),
                         rejected=sum(r['candidate']['status'] != 0 for r in rows))))


if __name__ == '__main__':
    main()
