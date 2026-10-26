#!/usr/bin/env python3
"""MEMORY definition and field visibility through fresh and retained CLI links."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import importlib.util
_support = importlib.util.spec_from_file_location("memory_discovery", Path(__file__).with_name("discover-correctness-memory-evaluation.py"))
_memory = importlib.util.module_from_spec(_support)
_support.loader.exec_module(_memory)
chosen = _memory.chosen
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    bald = args.bald.resolve()
    report = {'bald_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(), 'cases': []}
    with tempfile.TemporaryDirectory(prefix='bald-memory-repair-') as td:
        root = Path(td)
        def run(argv):
            p = subprocess.run(list(map(str, argv)), cwd=root, capture_output=True, timeout=60)
            return {'argv': list(map(str, argv)), 'rc': p.returncode, 'stderr': p.stderr.decode(errors='replace')}
        (root / 'entry.s').write_text('.global _start\n.text\n_start: lea _start(%rip),%rdi; shr $22,%rdi; mov $60,%eax; syscall\n')
        assert run(['as', root / 'entry.s', '-o', root / 'entry.o'])['rc'] == 0
        for lld in [False, True]:
            candidate = root / ('ld.lld' if lld else 'ld.bfd')
            candidate.symlink_to(bald)
            reference = reference_lld('ld.lld') if lld else Path('/usr/bin/ld')
            base = 'MEMORY { R : ORIGIN = DEFINED(foo) ? 0x400000 : 0x800000, LENGTH = 0x1000 } SECTIONS { .text : { chosen = .; *(.text) } > R }'
            variants = [
                ('before-literal', 'foo = 7; ' + base),
                ('after-literal', base + ' foo = 7;'),
                ('before-location', 'foo = ADDR(.text); ' + base),
                ('after-location', base + ' foo = ADDR(.text);'),
                ('missing', base),
                ('input-symbol', base.replace('DEFINED(foo)', 'DEFINED(_start)')),
                ('defsym', base),
                ('current-length', 'MEMORY { R : ORIGIN = LENGTH(R) == 0xffffffffffffffff ? 0x400000 : 0x800000, LENGTH = 0x1000 } SECTIONS { .text : { chosen = .; *(.text) } > R }'),
                ('literal-restored', base.replace('DEFINED(foo)', '1')),
            ]
            for label, text in variants + [variants[0]]:
                script = root / 'script.ld'
                script.write_text(text + '\n')
                case = {'lld': lld, 'label': label, 'script': text}
                for who, linker in [('reference', reference), ('retained', candidate), ('fresh', candidate)]:
                    output = root / (who + '.elf')
                    if who != 'retained':
                        output.unlink(missing_ok=True)
                    previous = output.read_bytes() if output.exists() else None
                    extra = ['--defsym', 'foo=7'] if label == 'defsym' else []
                    result = run([linker, *extra, '-T', script, root / 'entry.o', '-o', output])
                    if result['rc'] == 0:
                        result['symbol'] = chosen(output)
                        result['runtime'] = run([output])['rc']
                    else:
                        assert (output.read_bytes() if output.exists() else None) == previous, (case, who, 'failed link changed output')
                    case[who] = result
                for who in ['retained', 'fresh']:
                    a, b = case['reference'], case[who]
                    assert (a['rc'] == 0, a.get('symbol'), a.get('runtime')) == (b['rc'] == 0, b.get('symbol'), b.get('runtime')), case
                if case['fresh']['rc'] == 0:
                    assert (root / 'fresh.elf').read_bytes() == (root / 'retained.elf').read_bytes(), case
                report['cases'].append(case)
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(report["cases"])} MEMORY full CLI/reference/retained triples pass')


if __name__ == '__main__':
    main()
