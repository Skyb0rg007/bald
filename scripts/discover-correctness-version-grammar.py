#!/usr/bin/env python3
"""Record frontend-specific version-node scope and separator acceptance."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import runpy

support = runpy.run_path(str(Path(__file__).with_name('discover-correctness-inline-version.py')))
run, exports = support['run'], support['exports']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    binary = args.bald.resolve()
    drivers = root / 'drivers'
    drivers.mkdir(exist_ok=True)
    for name in ('ld', 'ld.lld'):
        link = drivers / name
        link.unlink(missing_ok=True)
        link.symlink_to(binary)
    asm, obj = root / 'input.s', root / 'input.o'
    asm.write_text('.text\n.byte 0x90\n' + ''.join(f'.globl {name}\n.type {name},@function\n'
                                     f'{name}: mov $7,%eax; ret\n'
                                     for name in ('probe', 'plain', 'decoy', 'other')) +
                   '.section .note.GNU-stack,"",@progbits\n')
    assert run(['clang', '-c', asm, '-o', obj])['status'] == 0
    cases = {
        'empty-global-semi': 'global: ;', 'empty-local-semi': 'local: ;',
        'empty-global': 'global:', 'empty-local': 'local:',
        'duplicate-global': 'global: plain; global: decoy;',
        'local-then-global': 'local: plain; global: decoy;',
        'global-local-global': 'global: plain; local: decoy; global: other;',
        'bare-semi': ';', 'double-semi': 'global: plain;;',
        'empty-trailing-local': 'global: plain; local:',
        'empty-trailing-local-semi': 'global: plain; local: ;',
        'valid-scopes': 'global: plain; local: decoy;',
        'valid-global': 'global: plain;', 'valid-local': 'local: decoy;',
        'valid-empty-node': '', 'valid-unscoped': 'plain;',
    }
    rows = []
    for case, body in cases.items():
        for route in ('standalone', 'inline'):
            script = root / f'{case}-{route}.ld'
            text = 'V1 { ' + body + ' };'
            script.write_text(('VERSION { ' + text + ' }') if route == 'inline' else text)
            for frontend in ('gnu', 'lld'):
                row = {'case': case, 'route': route, 'frontend': frontend,
                       'script_hex': script.read_bytes().hex(),
                       'assembly': asm.read_text()}
                ref = ['ld'] if frontend == 'gnu' else [args.lld, '-flavor', 'gnu']
                cand = [drivers / ('ld' if frontend == 'gnu' else 'ld.lld')]
                for label, tool in [('reference', ref), ('candidate', cand)]:
                    output = root / f'{case}-{route}-{frontend}-{label}.so'
                    output.unlink(missing_ok=True)
                    r = run(tool + ['-shared', '-T' if route == 'inline' else '--version-script',
                                    script, obj, '-o', output])
                    r['output_exists'] = output.exists()
                    if r['status'] == 0:
                        r['exports'] = exports(output)
                        lib = ctypes.CDLL(str(output))
                        r['native'] = lib.probe()
                        assert r['native'] == 7
                    row[label] = r
                a, b = row['reference'], row['candidate']
                row['mismatch'] = ((a['status'] == 0) != (b['status'] == 0)
                                   or a.get('exports') != b.get('exports'))
                rows.append(row)
    metadata = {'source': run(['git', 'rev-parse', 'HEAD'])['stdout'].strip(),
                'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'tools': {str(t): run(argv)['stdout'].splitlines()[0]
                          for t, argv in [('ld', ['ld', '--version']),
                                          (args.lld, [args.lld, '-flavor', 'gnu', '--version']),
                                          ('clang', ['clang', '--version'])]}, 'rows': rows}
    (root / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps({'pairs': len(rows), 'mismatches': sum(r['mismatch'] for r in rows),
                      'native_calls': sum('native' in r[k] for r in rows
                                          for k in ('reference', 'candidate'))}, indent=2))


if __name__ == '__main__':
    main()
