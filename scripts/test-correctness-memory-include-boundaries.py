#!/usr/bin/env python3
"""Compare MEMORY INCLUDE separator grammar against GNU ld and LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parser', type=Path, help='Standalone parser-oracle binary')
    parser.add_argument('--bald', type=Path, help='Shipping linker binary')
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--build-source')
    args = parser.parse_args()
    assert bool(args.parser) != bool(args.bald)
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    assembly = '.global _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    (work / 'start.s').write_text(assembly)
    subprocess.run(['as', 'start.s', '-o', 'start.o'], cwd=work, check=True)
    env = {**os.environ, 'BALD_CACHE': 'off'}
    fixtures = {'start.s': assembly}
    def region(name, address):
        return f'{name} (rwx) : ORIGIN = {address}, LENGTH = 0x10000'
    first, middle = region('first', '0x400000'), region('middle', '0x500000')
    extra, last = region('extra', '0x600000'), region('last', '0x700000')
    leaves = {'leaf.ld': middle, 'empty.ld': ''}
    for name, text in leaves.items():
        (work / name).write_text(text)
        fixtures[name] = text
    contents = {'empty': '', 'one': middle, 'two': middle + ' ' + extra,
                'nested': 'INCLUDE leaf.ld', 'nested-empty': 'INCLUDE empty.ld',
                'nested-two': 'INCLUDE leaf.ld ' + extra}
    payloads = {}
    for name, text in contents.items():
        payloads[name] = text
        for label, separator in [('comma', ','), ('double-comma', ',,'), ('semicolon', ';')]:
            payloads[name + '-leading-' + label] = separator + ' ' + text
            payloads[name + '-trailing-' + label] = text + ' ' + separator
    for separator in [',', ',,', ';', ',;', ';,']:
        payloads['two-between-' + separator] = middle + ' ' + separator + ' ' + extra
    cases = []
    for index, (label, content) in enumerate(payloads.items()):
        include = f'include-{index}.ld'
        (work / include).write_text(content)
        fixtures[include] = content
        for before in ['', first + ' ']:
            for leading in ['', ',', ',,', ';']:
                for after in ['', ' ' + last]:
                    for trailing in ['', ',', ',,', ';']:
                        body = before + leading + ' INCLUDE ' + include + ' ' + trailing + after
                        script = ('ENTRY(_start) MEMORY { ' + body + ' } SECTIONS { '
                                  '. = 0x400000; .text : { *(.text) } '
                                  '/DISCARD/ : { *(.data) *(.bss) } }\n')
                        path = f'case-{len(cases)}.ld'
                        (work / path).write_text(script)
                        fixtures[path] = script
                        cases.append(dict(case=path, payload=label))
    tools = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.resolve()}
    candidates = {}
    if args.bald:
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            directory = work / mode
            directory.mkdir(exist_ok=True)
            target = directory / name
            target.unlink(missing_ok=True)
            target.symlink_to(args.bald.resolve())
            candidates[mode] = target
    rows, mismatches = [], []
    for mode, reference in tools.items():
        parsed = None
        if args.parser:
            result = subprocess.run([str(args.parser.resolve()), mode], cwd=work,
                                    input=''.join(case['case'] + '\n' for case in cases),
                                    text=True, capture_output=True, check=True)
            parsed = [value == '1' for value in result.stdout.splitlines()]
            assert len(parsed) == len(cases)
        for index, case in enumerate(cases):
            output = work / 'out'
            record = dict(**case, mode=mode)
            for label, binary in [('reference', reference)] + ([] if parsed is not None else [('candidate', candidates[mode])]):
                output.unlink(missing_ok=True)
                command = [str(binary), '-T', case['case'], 'start.o', '-o', str(output)]
                result = subprocess.run(command, cwd=work, env=env, capture_output=True, timeout=30)
                accepted = result.returncode == 0
                assert output.exists() == accepted, command
                record[label] = dict(command=command, status=result.returncode,
                                     stderr=result.stderr.decode(errors='backslashreplace'))
                if accepted:
                    execution = subprocess.run([str(output)], cwd=work, capture_output=True, timeout=30)
                    assert execution.returncode == 7, command
                    record[label]['exit'] = execution.returncode
            if parsed is not None:
                record['candidate'] = dict(status=0 if parsed[index] else 1)
            if (record['reference']['status'] == 0) != (record['candidate']['status'] == 0):
                mismatches.append(record)
            rows.append(record)
    binaries = list(tools.values()) + [args.bald.resolve() if args.bald else args.parser.resolve()]
    report = dict(build_source=args.build_source, fixtures=fixtures, rows=rows,
                  tools={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in binaries},
                  mismatches=mismatches)
    (work / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(comparisons=len(rows), mismatches=len(mismatches),
                          executions=sum(r[t].get('exit') == 7 for r in rows for t in ['reference', 'candidate']))))
    assert not mismatches, mismatches[:4]


if __name__ == '__main__':
    main()
