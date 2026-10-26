#!/usr/bin/env python3
"""Compare complete ELF links for PHDR token quotation and separator grammar."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv, cwd):
    argv = list(map(str, argv))
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                       env={**os.environ, 'BALD_CACHE': '0'})
    return {'command': argv, 'status': p.returncode,
            'stdout': p.stdout.decode(errors='backslashreplace'),
            'stderr': p.stderr.decode(errors='backslashreplace')}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def headers(data):
    assert data[:4] == b'\x7fELF' and data[5] == 1
    wide = data[4] == 2
    typ, machine = struct.unpack_from('<HH', data, 16)
    if wide:
        entry, offset = struct.unpack_from('<QQ', data, 24)
        stride, count = struct.unpack_from('<HH', data, 54)
        records = [struct.unpack_from('<IIQQQQQQ', data, offset + i * stride)
                   for i in range(count)]
    else:
        entry, offset = struct.unpack_from('<II', data, 24)
        stride, count = struct.unpack_from('<HH', data, 42)
        records = []
        for i in range(count):
            t, o, v, p, f, m, flags, a = struct.unpack_from('<IIIIIIII', data, offset + i * stride)
            records.append((t, flags, o, v, p, f, m, a))
    return {'class': data[4], 'type': typ, 'machine': machine, 'entry': entry,
            'program_headers': [dict(zip(['type', 'flags', 'offset', 'vaddr', 'paddr',
                                         'filesz', 'memsz', 'align'], h)) for h in records]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--suite', choices=['quotes', 'separators', 'duplicates'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    cases = {
        'quoted-type': 'all "PT_LOAD" FLAGS(5);',
        'parenthesized-quoted-decimal-type': 'all ("1") FLAGS(5);',
        'parenthesized-quoted-hex-type': 'all ("0x1") FLAGS(5);',
        'parenthesized-quoted-name-type': 'all ("PT_LOAD") FLAGS(5);',
        'nested-quoted-decimal-type': 'all (("1")) FLAGS(5);',
        'parenthesized-numeric-type-control': 'all (1) FLAGS(5);',
        'quoted-type-leading-space': 'all " PT_LOAD" FLAGS(5);',
        'quoted-type-trailing-space': 'all "PT_LOAD " FLAGS(5);',
        'quoted-type-expression': 'all "PT_LOAD" + 0 FLAGS(5);',
        'quoted-decimal-type':  'all "1" FLAGS(5);',
        'quoted-hex-type': 'all "0x1" FLAGS(5);',
        'decimal-type-control': 'all 1 FLAGS(5);',
        'hex-type-control': 'all 0x1 FLAGS(5);',
        'quoted-flags': 'all PT_LOAD "FLAGS"(5);',
        'quoted-at': 'all PT_LOAD FILEHDR PHDRS "AT"(0x400000) FLAGS(5);',
        'quoted-filehdr': 'all PT_LOAD "FILEHDR" PHDRS FLAGS(5);',
        'quoted-phdrs': 'all PT_LOAD FILEHDR "PHDRS" FLAGS(5);',
        'plain-control': 'all PT_LOAD FLAGS(5);',
        'at-control': 'all PT_LOAD FILEHDR PHDRS AT(0x400000) FLAGS(5);',
        'headers-control': 'all PT_LOAD FILEHDR PHDRS FLAGS(5);',
    }
    if args.suite == 'separators':
        cases = {
            'leading-empty': '; all PT_LOAD FLAGS(5);',
            'trailing-empty': 'all PT_LOAD FLAGS(5); ;',
            'between-empty': 'all PT_LOAD FLAGS(5); ; other PT_NOTE;',
            'plain-control': 'all PT_LOAD FLAGS(5);',
            'two-declarations-control': 'all PT_LOAD FLAGS(5); other PT_NOTE;',
            'whitespace-control': '\n all PT_LOAD FLAGS(5); \n',
            'comment-control': '/* before */ all PT_LOAD FLAGS(5); /* after */',
        }
    if args.suite == 'duplicates':
        cases = {
            'flags-rx-rwx': 'all PT_LOAD FLAGS(5) FLAGS(7);',
            'flags-rwx-rx': 'all PT_LOAD FLAGS(7) FLAGS(5);',
            'at-low-high': 'all PT_LOAD FILEHDR PHDRS AT(0x400000) AT(0x500000) FLAGS(5);',
            'at-high-low': 'all PT_LOAD FILEHDR PHDRS AT(0x500000) AT(0x400000) FLAGS(5);',
            'identical-flags-control': 'all PT_LOAD FLAGS(5) FLAGS(5);',
            'identical-at-control': 'all PT_LOAD FILEHDR PHDRS AT(0x400000) AT(0x400000) FLAGS(5);',
            'single-flags-control': 'all PT_LOAD FLAGS(5);',
            'single-at-control': 'all PT_LOAD FILEHDR PHDRS AT(0x400000) FLAGS(5);',
        }
    rows = []
    assemblies = {}
    with tempfile.TemporaryDirectory(prefix='bald-phdr-grammar-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        for bits in [32, 64]:
            code = ('mov $1,%eax; mov $7,%ebx; int $0x80' if bits == 32 else
                    'mov $60,%eax; mov $7,%edi; syscall')
            assembly = '.global _start\n.text\n_start: ' + code + '\n'
            assemblies[bits] = assembly
            (work / 'entry.s').write_text(assembly)
            compiled = run(['clang', f'-m{bits}', '-c', 'entry.s', '-o', 'entry.o'], work)
            assert compiled['status'] == 0, compiled
            object_hash = digest(work / 'entry.o')
            for mode, reference in refs.items():
                for route in ['direct', 'include']:
                    for name, declaration in cases.items():
                        selector = ':all'
                        fragment = 'PHDRS { ' + declaration + ' }\n'
                        (work / 'fragment.ld').write_text(fragment)
                        script = (fragment if route == 'direct' else 'INCLUDE fragment.ld\n')
                        script += ('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; '
                                   '.text : { *(.text) } ' + selector + ' }\n')
                        (work / 'layout.ld').write_text(script)
                        row = {'bits': bits, 'mode': mode, 'route': route, 'case': name,
                               'script': script, 'fragment': fragment, 'compile': compiled,
                               'object_sha256': object_hash}
                        for label, linker in [('reference', reference),
                                              ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                            output = work / label
                            output.unlink(missing_ok=True)
                            cmd = [linker, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386',
                                   '-T', 'layout.ld', 'entry.o', '-o', output]
                            record = run(cmd, work)
                            record['output_exists'] = output.exists()
                            if record['status'] == 0:
                                record['sha256'] = digest(output)
                                record['elf'] = headers(output.read_bytes())
                                if bits == 64:
                                    record['native'] = run([output], work)
                                    assert record['native']['status'] == 7, record
                                else:
                                    record['runtime_scope'] = 'ELF32 decoded only; host rejects IA32 execution with ENOEXEC'
                            else:
                                assert not output.exists(), record
                            row[label] = record
                        row['acceptance_matches'] = ((row['reference']['status'] == 0) ==
                                                      (row['candidate']['status'] == 0))
                        row['field_discrepancies'] = []
                        if all('elf' in row[k] for k in ['reference', 'candidate']):
                            for field in ['flags', 'paddr']:
                                values = [[h[field] for h in row[k]['elf']['program_headers'] if h['type'] == 1]
                                          for k in ['reference', 'candidate']]
                                if values[0] != values[1]:
                                    row['field_discrepancies'].append(field)
                        rows.append(row)
    report = {'suite': args.suite, 'build_source': args.build_source,
              'build': 'cargo build -q -p bald --profile ci-test --no-default-features',
              'candidate_sha256': digest(candidate), 'assembly': assemblies,
              'references': {k: {'path': str(v), 'sha256': digest(v),
                                  'version': run([v, '--version'], Path.cwd())['stdout']}
                             for k, v in refs.items()},
              'pairs': len(rows), 'acceptance_discrepancies': sum(not r['acceptance_matches'] for r in rows),
              'field_discrepancies': sum(bool(r['field_discrepancies']) for r in rows),
              'native_executions': sum('native' in r[k] for r in rows for k in ['reference', 'candidate']),
              'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print({k: v for k, v in report.items() if k in ['pairs', 'acceptance_discrepancies', 'field_discrepancies', 'native_executions']})


if __name__ == '__main__':
    main()
