#!/usr/bin/env python3
"""Independent complete-link GNU V_TAG dollar-boundary oracle (112 pairs)."""
import argparse
import gzip
import json
from pathlib import Path
import runpy

BASE = runpy.run_path(str(Path(__file__).with_name('test-correctness-version-byte-repairs.py')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', required=True)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assembly = b'.text\n.byte 0x90\n.globl plain\n.type plain,@function\nplain:mov $7,%eax;ret\n.section .note.GNU-stack,"",@progbits\n'
    (root / 'input.s').write_bytes(assembly)
    BASE['checked'](['as', root / 'input.s', '-o', root / 'input.o'])
    rows = []
    for mode, reference in [('gnu', Path('/usr/bin/ld')), ('lld', args.lld.absolute())]:
        driver = root / ('ld' if mode == 'gnu' else 'ld.lld')
        driver.unlink(missing_ok=True)
        driver.symlink_to(args.bald.resolve())
        for name in ['$FIRST', 'A$B', '$', 'A_B', 'A.B', '$$DOUBLE', 'A.$B']:
            for quoted in [False, True]:
                token = '"' + name + '"' if quoted else name
                body = (token + ' { global: plain; local: *; };').encode()
                (root / 'version.ver').write_bytes(body)
                (root / 'version.ld').write_bytes(b'VERSION {' + body + b'}')
                (root / 'include.ld').write_text('INCLUDE "' + str(root / 'version.ld') + '"')
                for route, flags in [('standalone', ['--version-script', root / 'version.ver']),
                                     ('direct', ['-T', root / 'version.ld']),
                                     ('include', ['-T', root / 'include.ld']),
                                     ('positional', [root / 'version.ld'])]:
                    row = dict(mode=mode, name=name, quoted=quoted, route=route, body_hex=body.hex())
                    rows.append(row)
                    for label, tool in [('reference', reference), ('candidate', driver)]:
                        image = root / label
                        image.unlink(missing_ok=True)
                        worker = [tool, '--threads=1', '--no-fork'] if label == 'candidate' else [tool, *(['--threads=1'] if mode == 'lld' else [])]
                        result = BASE['run']([*worker, '-shared', '-soname', 'fixture.so', *flags, root / 'input.o', '-o', image])
                        record = {'status': result.returncode, 'stderr_hex': result.stderr.hex(), 'published': image.exists()}
                        row[label] = record
                        if result.returncode == 0:
                            metadata = BASE['shared_metadata'](image)
                            assert metadata['functions'] == [b'plain'.hex()], row
                            record['metadata'] = metadata
                            BASE['native_shared'](image, b'plain', (token if mode == 'lld' else name).encode())
                            record['native_lookup'] = 7
                        else:
                            assert not image.exists() and result.stderr, row
                    expected = mode == 'lld' or (name in ['$FIRST', '$', 'A_B', 'A.B'] and not (quoted and route == 'positional'))
                    assert (row['reference']['status'] == 0) == expected, row
                    assert (row['reference']['status'] == 0) == (row['candidate']['status'] == 0), row
                    if expected: assert row['reference']['metadata'] == row['candidate']['metadata'], row
    report = {'source': args.source, 'candidate_sha256': __import__('hashlib').sha256(args.bald.read_bytes()).hexdigest(),
              'harness_sha256': __import__('hashlib').sha256(Path(__file__).read_bytes()).hexdigest(),
              'assembly_hex': assembly.hex(), 'rows': rows}
    with gzip.open(root / 'results.json.gz', 'wt') as output: json.dump(report, output, indent=2)
    print({'pairs': len(rows), 'native_lookups': sum('native_lookup' in row[label] for row in rows for label in ['reference', 'candidate'])})


if __name__ == '__main__':
    main()
