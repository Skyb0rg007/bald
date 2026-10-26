#!/usr/bin/env python3
"""Qualify flag selection, section header grammar and feature edits with retained links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld


def run(command, cache=False):
    env = dict(os.environ)
    if cache:
        env.pop('BALD_CACHE', None)
    else:
        env['BALD_CACHE'] = '0'
    result = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=60)
    return {'command': list(map(str, command)), 'status': result.returncode,
            'stderr': result.stderr.decode(errors='replace'), 'stdout': result.stdout.decode(errors='replace')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def decode(path, feature):
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * stride)
               for i in range(count)]
    sh = headers[strings]
    names = data[sh[4]:sh[4] + sh[5]]
    section_names = [names[h[0]:].split(b'\0', 1)[0].decode() for h in headers]
    result = {}
    for name, h in zip(section_names, headers):
        if name in ['.custom', '.probe', '.one', '.two']:
            result[name] = {'type': h[1], 'flags': h[2], 'address': h[3],
                            'size': h[5], 'alignment': h[8],
                            'bytes': data[h[4]:h[4] + h[5]].hex() if h[1] != 8 else None}
    if feature:
        for h in headers:
            if h[1] != 2:
                continue
            strings = headers[h[6]]
            names = data[strings[4]:strings[4] + strings[5]]
            for at in range(h[4], h[4] + h[5], h[9]):
                name, _, _, section, value, _ = struct.unpack_from('<IBBHQQ', data, at)
                if names[name:].split(b'\0', 1)[0] == b'chosen':
                    result['chosen'] = {'value': value, 'section': section_names[section] if section < len(headers) else section}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source', help='Source commit used to build the frozen candidate')
    args = parser.parse_args()
    binary = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    flags = ['SHF_ALLOC&!SHF_WRITE', 'SHF_ALLOC & SHF_WRITE', '2', '02', '010',
             '!08', '0X2', 'FFH', '2K', '18014398509481984K', '0xffffffffffffffff',
             'UNKNOWN', '!UNKNOWN', 'SHF_COMPRESSED', 'SHF_GNU_RETAIN', '!!SHF_ALLOC',
             '!', '""', '', '& SHF_ALLOC', 'SHF_ALLOC &', 'SHF_ALLOC && SHF_WRITE',
             'SHF_ALLOC SHF_WRITE', '! SHF_WRITE', '18446744073709551616', '0b10',
             'K', '+2', 'SHF_ALLOC']
    headers = [('', ''), ('(NOLOAD)', ''), ('(READONLY)', ''),
               ('(TYPE = 0x70000001)', ''), ('(READONLY (TYPE = 0x70000001))', ''),
               ('(READONLY TYPE = 0x70000001)', ''), ('(NOLOAD) (NOLOAD)', ''),
               ('(NOLOAD) (TYPE = 0x70000001)', ''), ('(TYPE = 0x70000001) (TYPE = 0x70000002)', ''),
               ('', 'ALIGN(16) ALIGN(16)'), ('', 'AT(0) AT(0)'),
               ('', 'SUBALIGN(4) SUBALIGN(8)'), ('', 'AT(0) ALIGN(16) SUBALIGN(4)'),
               ('', 'ALIGN(16) AT(0)'), ('', 'SUBALIGN(4) ALIGN(16)'),
               ('', 'ONLY_IF_RO ONLY_IF_RW'), ('', 'ONLY_IF_RW ONLY_IF_RO'),
               ('', 'ONLY_IF_RO ONLY_IF_RO'), ('', 'ALIGN_WITH_INPUT'),
               ('', 'SPECIAL'), ('', '"ALIGN"(16)'), ('("NOLOAD")', ''), ('', '')]
    features = ['sane_expr', 'SaNe_ExPr', 'SANE_EXPR\tSANE_EXPR', 'SANE_EXPR\n',
                'SANE_EXPR\r', 'SANE_EXPR\v', 'SANE_EXPR\f', '\t\n\r\v\f',
                '', ' , ', 'BOGUS', 'SANE_EXPR\u00a0', 'sane_expr']
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-flag-header-repair-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(binary)
        assembly = '.globl _start\n.text\n_start: mov $chosen,%edi; shr $20,%edi; mov $60,%eax; syscall\n'
        for name, tail in [('entry', '.section .one,"a"\n.byte 0x11\n.section .two,"aw"\n.byte 0x22\n'), ('feature', '')]:
            (work / (name + '.s')).write_text(assembly + tail)
            assert run(['as', work / (name + '.s'), '-o', work / (name + '.o')])['status'] == 0
        for mode in ['gnu', 'lld']:
            for route in ['direct', 'include']:
                for family, cases in [('flags', flags), ('header', headers), ('feature', features if mode == 'gnu' else [])]:
                    for partial in ([False, True] if family == 'header' else [False]):
                        output = work / f'retained-{mode}-{route}-{family}-{partial}'
                        for case in cases:
                            prefix, start, address = ('', 0, 0) if partial else ('', 0x400000, 0x420000)
                            if family == 'flags':
                                prefix = 'PHDRS { image PT_LOAD FLAGS(7); }'
                                layout = f'chosen = 0x700000; {prefix} SECTIONS {{ .text {start:#x} : {{ *(.text) }} :image .custom : {{ INPUT_SECTION_FLAGS({case}) *(.one .two) }} :image }}'
                            elif family == 'header':
                                before, after = case
                                after = after.replace('AT(0)', f'AT({address:#x})')
                                before = before if before.startswith('("') else f'{address:#x} {before}'
                                phdr = '' if partial else 'PHDRS { image PT_LOAD FLAGS(7); }'
                                binding = '' if partial else ':image'
                                layout = f'"NOLOAD" = {address:#x}; chosen = 0x700000; {phdr} SECTIONS {{ .text {start:#x} : {{ *(.text) }} {binding} .probe {before} : {after} {{ *(.one .two) }} {binding} }}'
                            else:
                                layout = f'LD_FEATURE("{case}") SECTIONS {{ .text 0x400004 : {{ s = .; *(.text) }} chosen = s * 2; }}'
                            (work / 'included.ld').write_text(layout)
                            (work / 'layout.ld').write_text(layout if route == 'direct' else f'INCLUDE "{work / "included.ld"}"')
                            row = {'mode': mode, 'route': route, 'family': family, 'partial': partial, 'case': case, 'script': layout}
                            for arm, linker, cache in [('reference', refs[mode], False), ('fresh', work / ('ld' if mode == 'gnu' else 'ld.lld'), False), ('retained', work / ('ld' if mode == 'gnu' else 'ld.lld'), True)]:
                                out = output if cache else work / arm
                                if not cache:
                                    out.unlink(missing_ok=True)
                                previous = digest(out)
                                command = [linker, *(['--threads=1', '--no-fork'] if arm != 'reference' else ['--threads=1'] if mode == 'lld' else []), *(['-r'] if partial else []), '-T', work / 'layout.ld', work / ('feature.o' if family == 'feature' else 'entry.o'), '-o', out]
                                record = run(command, cache)
                                record['output_exists'] = out.exists()
                                record['previous_sha256'] = previous
                                record['sha256'] = digest(out)
                                if record['status'] == 0:
                                    record['metadata'] = decode(out, family == 'feature')
                                    if not partial:
                                        record['native_exit'] = run([out])['status']
                                        expected = (record['metadata']['chosen']['value'] >> 20) & 255 if family == 'feature' else 7
                                        assert record['native_exit'] == expected, (row, record)
                                elif cache:
                                    assert record['sha256'] in (None, previous), (row, record)
                                else:
                                    assert not out.exists(), (row, record)
                                row[arm] = record
                            ref, fresh, retained = row['reference'], row['fresh'], row['retained']
                            row['matches'] = all(ref.get(key) == fresh.get(key) == retained.get(key) for key in ['status', 'metadata', 'native_exit'])
                            if fresh['status'] == 0:
                                row['matches'] &= fresh['sha256'] == retained['sha256']
                            if family == 'flags' and mode == 'gnu' and 'unrecognized INPUT_SECTION_FLAG' in ref['stderr']:
                                row['matches'] &= all('unrecognized INPUT_SECTION_FLAG' in record['stderr'] for record in [fresh, retained])
                            rows.append(row)
    report = {'source': args.source or run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(), 'binary_sha256': digest(binary),
              'cases': len(rows), 'links': len(rows) * 3, 'mismatches': sum(not row['matches'] for row in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(report['cases'], 'cases;', report['links'], 'links;', report['mismatches'], 'mismatches')
    for row in rows:
        if not row['matches']:
            print(row['mode'], row['route'], row['family'], row['partial'], repr(row['case']))
    raise SystemExit(bool(report['mismatches']))


if __name__ == '__main__':
    main()
