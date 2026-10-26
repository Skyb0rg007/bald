#!/usr/bin/env python3
"""Reproduce script size/path discoveries; records observations, not repair tests."""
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
    parser.add_argument('family', choices=['size', 'output'])
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    bald, lld = args.bald.resolve(), args.lld.resolve()
    gnu = Path(shutil.which('ld')).resolve()
    report = dict(family=args.family,
                  source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  binaries={str(p): sha(p) for p in [bald, lld, gnu]},
                  versions={str(p): subprocess.check_output([p, *(['-flavor', 'gnu'] if p == lld else []), '--version']).decode(errors='replace')
                            for p in [lld, gnu]}, cases=[])
    with tempfile.TemporaryDirectory(prefix='bald-script-discovery-') as tmp:
        root = Path(tmp)
        (root/'entry.s').write_text('.text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        subprocess.run(['as', 'entry.s', '-o', 'entry.o'], cwd=root, check=True)
        cases = []
        layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
        if args.family == 'size':
            for size in [1048575, 1048576, 1048577, 2097152]:
                prefix = b'INPUT(entry.o)\n' + layout + b'/*'
                data = prefix + b'x'*(size-len(prefix)-2) + b'*/'
                assert len(data) == size
                cases.append((str(size), data, b'out'))
        else:
            for name in [b'plain', 'café'.encode(), b'raw\xff', b'raw\xc3',
                         'raw\ufffd'.encode()]:
                cases.append((name.hex(), b'OUTPUT("'+name+b'")\nINPUT(entry.o)\n' + layout, name))
        for label, data, output in cases:
            (root/'case.ld').write_bytes(data)
            for flavor, reference in [('gnu', gnu), ('lld', lld)]:
                for explicit in [False, True]:
                    row = dict(label=label, size=len(data), script_sha256=hashlib.sha256(data).hexdigest(),
                               flavor=flavor, explicit=explicit, output_hex=output.hex())
                    for who, binary in [('reference', reference), ('bald', bald)]:
                        out = root/os.fsdecode(output)
                        out.unlink(missing_ok=True)
                        (root/'a.out').unlink(missing_ok=True)
                        cmd = [str(binary)]
                        if who == 'reference' and flavor == 'lld':
                            cmd += ['-flavor', 'gnu']
                        if who == 'bald':
                            cmd += (['-flavor', 'gnu'] if flavor == 'lld' else []) + ['--no-fork']
                        cmd += (['-T'] if explicit else []) + ['case.ld']
                        if args.family == 'size':
                            cmd += ['-o', 'out']
                        result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=30,
                                                env=dict(os.environ, BALD_CACHE='0'))
                        record = dict(argv=cmd, status=result.returncode,
                                      stderr=result.stderr.decode(errors='backslashreplace'),
                                      requested_output_exists=out.exists())
                        if result.returncode == 0:
                            if not out.exists() and (root/'a.out').exists():
                                out = root/'a.out'
                            assert out.exists(), record
                            record['actual_output_hex'] = os.fsencode(out.name).hex()
                            record['sha256'] = sha(out)
                            record['native_exit'] = subprocess.run([str(out)], cwd=root, timeout=10).returncode
                            assert record['native_exit'] == 7, record
                        row[who] = record
                    row['mismatch'] = (row['reference']['status'] != row['bald']['status'] or
                                       row['reference'].get('actual_output_hex') != row['bald'].get('actual_output_hex'))
                    report['cases'].append(row)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(cases=len(report['cases']), mismatches=sum(c['mismatch'] for c in report['cases']))))


if __name__ == '__main__':
    main()
