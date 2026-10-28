#!/usr/bin/env python3
"""Replay the frozen F633–F732 regressions against immutable shipping binaries."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--reference-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', required=True, help='Source commit of the supplied binaries')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    binaries, reference, out = args.bin_dir.resolve(), args.reference_dir.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    cases = [(name, [str(binaries/binary)]) for name, binary in [
        ('f633-f635', 'bald-macho'), ('f633-f662-elf', 'bald-elf'),
        ('f636-f642', 'bald-elf'), ('f638-f639', 'bald-elf'),
        ('f640-call-routing', 'bald-elf'), ('f641', 'bald-elf'),
        ('f645', 'bald-pe'), ('f646', 'bald-pe'), ('pe-entry-inference', 'bald-pe'),
        ('f651', 'bald-elf'),
        ('f655-f656', 'bald-elf'), ('f657-f662', 'bald-elf'),
        ('f663', 'bald-elf'), ('f663-f691', 'bald-elf'),
        ('f719-f732', 'bald'), ('round2-process', 'bald'),
    ]]
    cases += [(name, ['--bald', str(binaries/'bald-elf'), '--out', str(out/name)])
              for name in ['f640-ppc32-calls', 'f640-import-veneers']]
    common = ['--bin-dir', str(binaries), '--reference-dir', str(reference)]
    cases.append(('f692-f715', [*common, '--out', str(out/'args')]))
    cases += [('f695-pe-dwarf', [*common, '--out', str(out/f'dwarf-{count}'),
                               '--pointer-count', str(count)]) for count in [0, 3000]]
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    before = {name: digest(binaries/name) for name in ['bald', 'bald-elf', 'bald-macho', 'bald-pe', 'bald-wasm']}
    def run(index_case):
        index, (name, flags) = index_case
        script = root/f'scripts/test-correctness-{name}.py'
        log = out/f'{index:02}-{name}.log'
        environment = dict(os.environ, BALD_COMPLETION_ROUTES=str(out/f'{index:02}-routes.jsonl'))
        command = [sys.executable, str(script), *flags]
        with log.open('w') as stream:
            result = subprocess.run(command, cwd=root, stdout=stream, stderr=subprocess.STDOUT, env=environment)
        print(f'{name}: {result.returncode}', flush=True)
        return {'script': str(script.relative_to(root)), 'sha256': digest(script),
                'command': command, 'exit': result.returncode, 'log': log.name}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(pool.map(run, enumerate(cases)))
    after = {name: digest(binaries/name) for name in before}
    report = {'source': args.source, 'binaries_before': before, 'binaries_after': after,
              'harness_sha256': digest(Path(__file__)), 'regressions': rows,
              'all_pass': before == after and all(row['exit'] == 0 for row in rows)}
    (out/'summary.json').write_text(json.dumps(report, indent=2)+'\n')
    raise SystemExit(not report['all_pass'])


if __name__ == '__main__':
    main()
