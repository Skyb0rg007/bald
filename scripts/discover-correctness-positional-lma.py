#!/usr/bin/env python3
"""Compare GNU positional script load-address application with explicit controls."""
import argparse
import json
from pathlib import Path
import runpy

support = runpy.run_path(str(Path(__file__).with_name('discover-correctness-region-phdr-placement-bytes.py')))
run, elf, digest = (support[k] for k in ('run', 'elf', 'digest'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--source', required=True)
    args = parser.parse_args()
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidate = args.bald.resolve()
    driver = root / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(candidate)
    assembly = b'.global _start\n.text\n_start: mov $60,%eax; mov payload(%rip),%edi; syscall\n.data\npayload: .long 7\n'
    (root / 'input.s').write_bytes(assembly)
    assembled = run(['/usr/bin/as', '--64', 'input.s', '-o', 'input.o'], root)
    assert assembled['status'] == 0, assembled
    rows = []
    for names in ('standard', 'custom'):
        text_name = b'.text' if names == 'standard' else b'.custom_text'
        data_name = b'.data' if names == 'standard' else b'.custom_data'
        for kind in ('none', 'region', 'expression'):
            script = (b'MEMORY { run (rwx) : ORIGIN = 0x400000, LENGTH = 0x20000 '
                      b'rom : ORIGIN = 0x800000, LENGTH = 0x20000 } SECTIONS { ')
            for name, pattern, address in ((text_name, b'.text', b'0x800000'),
                                            (data_name, b'.data', b'0x80000d')):
                script += name + b' : '
                if kind == 'expression':
                    script += b'AT(' + address + b') '
                script += b'{ *(' + pattern + b') } >run '
                if kind == 'region':
                    script += b'AT>rom '
            script += b'}\n'
            (root / 'body.ld').write_bytes(script)
            (root / 'outer.ld').write_bytes(b'INCLUDE body.ld\n')
            for route in ('explicit', 'explicit-include', 'positional', 'positional-include'):
                filename = 'outer.ld' if route.endswith('include') else 'body.ld'
                row = dict(names=names, kind=kind, route=route, script_hex=script.hex())
                for label, tool in (('reference', Path('/usr/bin/ld')), ('candidate', driver)):
                    output = root / (label + '.out')
                    output.unlink(missing_ok=True)
                    result = run([tool, '-e', '_start', 'input.o',
                                  *(['-T', filename] if route.startswith('explicit') else [filename]),
                                  '-o', output], root)
                    result['published'] = output.exists()
                    assert result['status'] == 0, result
                    decoded = elf(output)
                    result['elf'] = decoded
                    loads = [h for h in decoded['phdrs'] if h[0] == 1 and
                             h[3] <= decoded['entry'] < h[3] + h[6]]
                    assert len(loads) == 1, loads
                    result['entry_lma'] = loads[0][4] + decoded['entry'] - loads[0][3]
                    result['native'] = run([output], root)
                    assert result['native']['status'] == 7, result
                    row[label] = result
                row['discrepancy'] = row['reference']['entry_lma'] != row['candidate']['entry_lma']
                rows.append(row)
    report = dict(source=args.source, assembly_hex=assembly.hex(), assembled=assembled,
                  tools={str(t): dict(sha256=digest(t), version=run([t, '--version'], root))
                         for t in (candidate, Path('/usr/bin/ld'), Path('/usr/bin/as'))}, rows=rows)
    (root / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(pairs=len(rows), discrepancies=sum(r['discrepancy'] for r in rows))))


if __name__ == '__main__':
    main()
