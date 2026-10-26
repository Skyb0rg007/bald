#!/usr/bin/env python3
"""Record complete GNU STARTUP links, exact input bytes and native outcomes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('family', choices=['bytes', 'repeat', 'implicit'])
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    bald = args.bald.resolve()
    gnu = Path(shutil.which('ld')).resolve()
    report = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  binaries={str(p): sha(p) for p in [bald, gnu]},
                  reference_version=subprocess.check_output([gnu, '--version'], text=True),
                  family=args.family, cases=[])
    with tempfile.TemporaryDirectory(prefix='bald-startup-discovery-') as tmp:
        root = Path(tmp)
        sources = {'entry': '.text\n.globl _start\n_start: mov answer(%rip),%edi; mov $60,%eax; syscall\n',
                   'helper': '.data\n.globl answer\nanswer: .long 7\n',
                   'other': '.data\n.globl second\nsecond: .long 11\n'}
        if args.family == 'implicit':
            sources['entry'] += '.data\n.weak answer\nanswer: .long 3\n'
        for name, source in sources.items():
            (root / (name + '.s')).write_text(source)
            subprocess.run(['as', name + '.s', '-o', name + '.o'], cwd=root, check=True)
        layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } }\n'
        cases = []
        if args.family == 'bytes':
            for name in [b'plain.o', 'café.o'.encode(), b'raw\xff.o', b'raw\xc3.o', 'raw\ufffd.o'.encode()]:
                (root / os.fsdecode(name)).write_bytes((root / 'helper.o').read_bytes())
                for route in ['direct', 'include']:
                    # GNU requires quotes around non-ASCII filename bytes.
                    for quoted in ([False, True] if name == b'plain.o' else [True]):
                        token = b'"' + name + b'"' if quoted else name
                        cases.append((name.hex() + '-' + route + '-' + str(quoted),
                                      b'STARTUP(' + token + b')\n', route, name, True))
        elif args.family == 'repeat':
            for route in ['direct', 'include', 'separate']:
                for second in [None, b'helper.o', b'other.o', b'missing.o']:
                    directives = b'STARTUP(helper.o)\n'
                    if second is not None:
                        directives += b'STARTUP(' + second + b')\n'
                    cases.append((route + '-' + str(second), directives, route, b'helper.o', True))
        else:
            for command in [b'STARTUP', b'INPUT']:
                for route in ['direct', 'include']:
                    for absolute in [False, True]:
                        name = os.fsencode(root / 'helper.o') if absolute else b'helper.o'
                        for explicit in [False, True]:
                            cases.append((f'{command.decode()}-{route}-{absolute}-{explicit}',
                                          command + b'("' + name + b'")\n', route, name, explicit))
        for label, directives, route, name, explicit in cases:
            script = directives + layout
            extra = []
            if route == 'include':
                (root / 'included.ld').write_bytes(directives)
                script = b'INCLUDE included.ld\n' + layout
            elif route == 'separate':
                parts = directives.splitlines(keepends=True)
                script = parts[0] + layout
                (root / 'second.ld').write_bytes(b''.join(parts[1:]))
                extra = ['-T', 'second.ld']
            (root / 'case.ld').write_bytes(script)
            row = dict(label=label, input_hex=name.hex(), route=route, explicit=explicit,
                       script_hex=script.hex(), directives_hex=directives.hex())
            for who, binary in [('reference', gnu), ('bald', bald)]:
                out = root / 'out'
                out.unlink(missing_ok=True)
                cmd = [str(binary)] + (['--no-fork'] if who == 'bald' else [])
                cmd += (['-T'] if explicit else []) + ['case.ld', *extra, 'entry.o', '-o', 'out']
                result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=30,
                                        env=dict(os.environ, BALD_CACHE='0'))
                record = dict(argv=cmd, status=result.returncode,
                              stderr=result.stderr.decode(errors='backslashreplace'),
                              output_exists=out.exists())
                if result.returncode == 0:
                    assert out.exists(), record
                    record['output_sha256'] = sha(out)
                    record['symbols'] = subprocess.check_output(['nm', 'out'], cwd=root, text=True)
                    record['native_exit'] = subprocess.run([str(out)], cwd=root, timeout=10).returncode
                    assert record['native_exit'] in ([3, 7] if args.family == 'implicit' else [7]), record
                row[who] = record
            row['mismatch'] = ((row['reference']['status'] == 0) != (row['bald']['status'] == 0)
                               or row['reference'].get('native_exit') != row['bald'].get('native_exit'))
            report['cases'].append(row)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(cases=len(report['cases']), mismatches=sum(c['mismatch'] for c in report['cases']))))


if __name__ == '__main__':
    main()
