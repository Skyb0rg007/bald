#!/usr/bin/env python3
"""GNU partial discarded-target diagnostics and LLD deferred resolution controls."""
import argparse
import json
from pathlib import Path
import tempfile
from correctness_elf_facts import digest, elf, run


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--source', default='reference-only')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true')
    a = p.parse_args()
    rows = []
    refs = dict(gnu=Path('/usr/bin/ld'), lld=a.lld.absolute())
    with tempfile.TemporaryDirectory(prefix='partial-discard-') as directory:
        work = Path(directory)
        for mode in refs:
            if a.bald:
                (work / ('ld' if mode == 'gnu' else 'ld.lld')).symlink_to(a.bald.resolve())
            for bits in [32, 64]:
                for route in ['direct', 'include']:
                    retained = work / 'retained'
                    for case in ['source-discard', 'local', 'global', 'weak', 'exclude']:
                        binding = '.globl target\n' if case == 'global' else '.weak target\n' if case == 'weak' else ''
                        assembly = ('.text\n.globl _start\n_start: ret\n.section .source,"aw"\npointer: ' +
                                    ('.quad ' if bits == 64 else '.long ') + 'target\n' +
                                    '.section .drop,"aw"\n' + binding + 'target: .long 7\n' +
                                    '.section .excluded,"awe"\n.long 9\n')
                        (work / 'input.s').write_text(assembly)
                        assembled = run(['as', '--' + str(bits), 'input.s', '-o', 'input.o'], work)
                        assert assembled['status'] == 0, assembled
                        discard = '.source' if case == 'source-discard' else '.drop' if case != 'exclude' else '.unused'
                        script = 'SECTIONS { .text : { *(.text) } /DISCARD/ : { *(' + discard + ') } }'
                        (work / 'fragment.ld').write_text(script)
                        (work / 'script.ld').write_text('INCLUDE fragment.ld' if route == 'include' else script)
                        row = dict(mode=mode, bits=bits, route=route, case=case,
                                   script=script, assembly=assembly, input=elf(work / 'input.o'),
                                   input_sha256=digest(work / 'input.o'), assembly_command=assembled)
                        expected = mode == 'lld' or case in ['source-discard', 'exclude']
                        tools = [('reference', refs[mode])]
                        if a.bald:
                            tools += [('fresh', work / ('ld' if mode == 'gnu' else 'ld.lld')),
                                      ('retained', work / ('ld' if mode == 'gnu' else 'ld.lld'))]
                        previous = digest(retained) if retained.exists() else None
                        for label, tool in tools:
                            image = work / label
                            if label != 'retained':
                                image.unlink(missing_ok=True)
                            flags = ['--threads=1'] if mode == 'lld' and label == 'reference' else []
                            if label != 'reference':
                                flags = ['--no-fork', '--threads=1']
                            result = run([tool, *flags, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                          '-r', '-T', 'script.ld', 'input.o', '-o', image], work,
                                         work / 'cache' if label == 'retained' else 'off')
                            result['published'] = image.exists()
                            if result['status'] == 0:
                                result.update(elf=elf(image), sha256=digest(image))
                                assert result['elf']['type'] == 1, row
                                assert '.excluded' in result['elf']['sections'], row
                                assert result['elf']['sections']['.excluded']['flags'] & 0x80000000, row
                                if case == 'source-discard':
                                    assert not result['elf']['relocations'], row
                                if label == 'retained':
                                    assert result['sha256'] == row['fresh']['sha256'], row
                            else:
                                assert result['stderr_hex'], row
                                after = digest(image) if image.exists() else None
                                assert after is None or label == 'retained' and after == previous, row
                                result.update(previous_sha256=previous, rejected_sha256=after)
                            row[label] = result
                            if (result['status'] == 0) != expected:
                                row.setdefault('discrepancies', []).append(label + ' acceptance')
                                assert a.audit, row
                        rows.append(row)
    report = dict(source=a.source, candidate_sha256=digest(a.bald) if a.bald else None,
                  references={name: dict(path=str(tool), sha256=digest(tool)) for name, tool in refs.items()},
                  comparisons=len(rows), discrepancies=sum(bool(r.get('discrepancies')) for r in rows), rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} partial discarded-target and SHF_EXCLUDE comparisons; {report["discrepancies"]} discrepancies')


if __name__ == '__main__':
    main()
