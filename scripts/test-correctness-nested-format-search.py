#!/usr/bin/env python3
"""Exact GNU searched-script format identity, repetition and endian alternatives."""
import argparse
import json
from pathlib import Path
import tempfile
from correctness_elf_facts import digest, elf, run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path)
    p.add_argument('--source', default='reference-only')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix='nested-format-search-') as directory:
        w = Path(directory)
        if a.bald:
            (w / 'ld').symlink_to(a.bald.resolve())
        for bits in [32, 64]:
            (w / 'input.s').write_text('.text\n.globl _start\n_start: ret\n')
            compiled = run(['as', '--' + str(bits), 'input.s', '-o', 'input.o'], w)
            assert compiled['status'] == 0, compiled
            native = b'elf32-i386' if bits == 32 else b'elf64-x86-64'
            other = b'elf64-x86-64' if bits == 32 else b'elf32-i386'
            generic = b'elf' + str(bits).encode() + b'-little'
            def declaration(name):
                return b'OUTPUT_FORMAT(' + name + b')'
            good, bad = declaration(native), declaration(b'garbage')
            triple = declaration(b'garbage , ' + native + b' , ' + native)
            cases = [('native', good, [], b''), ('unknown', bad, [], b''),
                     ('wrong-class', declaration(other), [], b''),
                     ('generic-under-native', declaration(generic), [], b''),
                     ('native-unknown', good + bad, [], b''),
                     ('unknown-native', bad + good, [], b''),
                     ('native-repeated', good + good, [], b''),
                     ('triple-default', triple, [], b''),
                     ('triple-little', triple, ['-EL'], b''),
                     ('triple-big', triple, ['-EB'], b''),
                     ('generic-current', declaration(generic), [], declaration(generic)),
                     ('raw-invalid', declaration(b'"raw-\xff"'), [], b'')]
            for route in ['direct', 'include', 'positional']:
                for label, inner, endian, prefix in cases:
                    outer = prefix + b' INPUT(inner.ld)'
                    (w / 'inner.ld').write_bytes(inner)
                    (w / 'outer.ld').write_bytes(outer)
                    (w / 'script.ld').write_bytes(b'INCLUDE outer.ld' if route == 'include' else outer)
                    options = ['script.ld'] if route == 'positional' else ['-T', 'script.ld']
                    row = dict(bits=bits, route=route, label=label, inner_hex=inner.hex(),
                               outer_hex=outer.hex(), endian=endian, input_sha256=digest(w / 'input.o'))
                    tools = [('reference', Path('/usr/bin/ld'))]
                    if a.bald:
                        tools += [('fresh', w / 'ld'), ('retained', w / 'ld')]
                    retained = w / 'retained'
                    before = digest(retained) if retained.exists() else None
                    for kind, tool in tools:
                        output = w / kind
                        if kind != 'retained':
                            output.unlink(missing_ok=True)
                        flags = [] if kind == 'reference' else ['--no-fork', '--threads=1']
                        result = run([tool, *flags, *endian, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                      '-r', *options, 'input.o', '-o', output], w,
                                     w / 'cache' if kind == 'retained' else 'off')
                        result['published'] = output.exists()
                        if result['status'] == 0:
                            facts = elf(output)
                            result.update(target={key: facts[key] for key in ['elf_class', 'type', 'machine']},
                                          sha256=digest(output))
                            if kind == 'retained':
                                assert result['sha256'] == row['fresh']['sha256'], row
                        else:
                            assert result['stderr_hex'], row
                            after = digest(output) if output.exists() else None
                            assert after is None or kind == 'retained' and after == before, row
                            result.update(previous_sha256=before, rejected_sha256=after)
                        row[kind] = result
                        if kind != 'reference':
                            matches = (result['status'] == 0) == (row['reference']['status'] == 0)
                            matches &= result.get('target') == row['reference'].get('target')
                            if not matches:
                                row.setdefault('discrepancies', []).append(kind)
                                assert a.audit, row
                    rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald) if a.bald else None,
                  reference_sha256=digest('/usr/bin/ld'), comparisons=len(rows),
                  discrepancies=sum(bool(r.get('discrepancies')) for r in rows), rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} exact nested GNU format identity comparisons; {report["discrepancies"]} discrepancies')


if __name__ == '__main__':
    main()
