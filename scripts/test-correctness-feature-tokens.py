#!/usr/bin/env python3
"""Reference/fresh/retained GNU LD_FEATURE qualification, including script edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess

CHOSEN = runpy.run_path(str(Path(__file__).with_name('discover-correctness-feature-tokens.py')))['chosen']


def run(command, cache='0'):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': str(cache)})


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    driver = root / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(args.bald.resolve())
    assembly = '.globl _start\n.text\n_start: mov $chosen,%edi; shr $20,%edi; mov $60,%eax; syscall\n'
    (root / 'entry.s').write_text(assembly)
    assembled = run(['as', root / 'entry.s', '-o', root / 'entry.o'])
    assert assembled.returncode == 0, assembled.stderr
    features = ['SANE_EXPR', 'sane_expr', 'SaNe_ExPr', 'SANE_EXPR\tSANE_EXPR',
                'SANE_EXPR\nSANE_EXPR', 'SANE_EXPR\rSANE_EXPR',
                'SANE_EXPR\vSANE_EXPR', 'SANE_EXPR\fSANE_EXPR',
                '', ' , ', '\t', '\n', '\r', '\v', '\f',
                'UNKNOWN', 'SANE_EXPR UNKNOWN', 'SANE_EXPR\u00a0', 'SANE_EXPR']
    rows = []
    for route in ['direct', 'include']:
        for repeated in [False, True]:
            work = root / f'{route}-{int(repeated)}'
            work.mkdir(exist_ok=True)
            for edit, feature in enumerate(features):
                directive = f'LD_FEATURE("{feature}")'
                if repeated:
                    directive = 'LD_FEATURE("sane_expr") ' + directive + ' LD_FEATURE(" \t\v")'
                (work / 'included.ld').write_text(directive)
                prefix = directive if route == 'direct' else f'INCLUDE "{work / "included.ld"}"'
                script = prefix + '\nSECTIONS { . = 0x400004; .text : { s = .; *(.text) } chosen = s * 2; }'
                (work / 'layout.ld').write_text(script)
                row = {'route': route, 'repeated': repeated, 'edit': edit,
                       'feature': feature, 'script': script, 'included': directive}
                retained = work / 'retained'
                prior = retained.read_bytes() if retained.exists() else None
                for label, linker in [('reference', Path('/usr/bin/ld')), ('fresh', driver), ('retained', driver)]:
                    image = work / label
                    if label != 'retained':
                        image.unlink(missing_ok=True)
                    command = [linker, '-T', work / 'layout.ld', root / 'entry.o', '-o', image]
                    result = run(command, work / 'cache' if label == 'retained' else '0')
                    record = {'command': list(map(str, command)), 'status': result.returncode,
                              'stderr': result.stderr.decode(errors='replace'), 'published': image.exists()}
                    if result.returncode == 0:
                        record['chosen'] = CHOSEN(image)
                        record['sha256'] = digest(image)
                        record['native_exit'] = run([image]).returncode
                        assert record['native_exit'] == record['chosen']['value'] >> 20, record
                    elif label == 'retained':
                        assert not image.exists() or image.read_bytes() == prior, record
                    else:
                        assert not image.exists(), record
                    if result.returncode and label != 'reference':
                        assert b'unknown feature' in result.stderr, record
                    row[label] = record
                reference, fresh, retained = [row[key] for key in ['reference', 'fresh', 'retained']]
                assert (reference['status'] == 0) == (fresh['status'] == 0) == (retained['status'] == 0), row
                if fresh['status'] == 0:
                    assert reference['chosen'] == fresh['chosen'] == retained['chosen'], row
                    assert fresh['sha256'] == retained['sha256'], row
                rows.append(row)
    report = {'build_source': args.build_source, 'binary_sha256': digest(args.bald),
              'reference_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
              'reference_sha256': digest(Path('/usr/bin/ld')), 'assembly': assembly,
              'cases': len(rows), 'mismatches': 0, 'rows': rows}
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} reference/fresh/retained cases pass')


if __name__ == '__main__':
    main()
