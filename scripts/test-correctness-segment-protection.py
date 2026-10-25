#!/usr/bin/env python3
"""F26-R1: compare complete fresh and retained Mach-O segment protection links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "macho_option_grammar", Path(__file__).with_name("discover-macho-option-grammar.py"))
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
decode = _module.decode
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    candidate = args.bald.resolve()
    reference = reference_lld('ld64.lld')
    evidence = []

    def run(command, cached=False):
        env = dict(os.environ)
        if cached:
            env.pop('BALD_CACHE', None)
        else:
            env['BALD_CACHE'] = 'off'
        result = subprocess.run(list(map(str, command)), capture_output=True, env=env, timeout=60)
        return dict(argv=list(map(str, command)), status=result.returncode,
                    stderr=result.stderr.decode(errors='backslashreplace'))

    for arch in ['x86_64', 'arm64']:
        directory = root / arch
        directory.mkdir(exist_ok=True)
        source = directory / 'input.s'
        source.write_text('.text\n.globl _main\n_main: ret\n.data\n.globl _value\n_value: .quad 7\n')
        obj = source.with_suffix('.o')
        assert run(['clang', '--target='+arch+'-apple-macos11', '-c', source, '-o', obj])['status'] == 0
        common = ['-arch', arch, '-platform_version', 'macos', '11', '11', '-no_uuid']
        provider = directory / 'libSystem.dylib'
        assert run([reference, *common, '-dylib', '-install_name',
                    '/usr/lib/libSystem.B.dylib', obj, '-o', provider])['status'] == 0
        common += ['-e', '_main', '-L', directory, '-lSystem', obj]
        cases = []
        for value in ['r', 'rw', 'rwx', '-', '', 'r-x', 'rw-', '-r', '--',
                      'rr', 'x-w-r', 'none', 'NONE', 'R', 'RW', 'RX', 'q', 'r w']:
            for segment in ['__DATA', '__ABSENT']:
                cases.append((segment+'_'+repr(value), ['-segprot', segment, value, value]))
        cases += [('subset-valid', ['-segprot', '__DATA', 'rwx', 'r-x']),
                  ('subset-invalid', ['-segprot', '__DATA', 'r', 'rw']),
                  ('repeated', ['-segprot', '__DATA', 'rw', 'r', '-segprot', '__DATA', 'rwx', 'r-x']),
                  ('repeated-text', ['-segprot', '__TEXT', 'r-x', 'r-x', '-segprot', '__TEXT', 'rwx', 'r-x']),
                  ('repeated-pagezero', ['-segprot', '__PAGEZERO', '-', '-', '-segprot', '__PAGEZERO', 'r', 'r']),
                  ('repeated-invalid', ['-segprot', '__DATA', 'rw', 'r', '-segprot', '__DATA', 'NONE', 'NONE'])]
        for route in ['direct', 'response']:
            for index, (label, options) in enumerate(cases):
                record = dict(arch=arch, route=route, label=label, options=options)
                for role, binary in [('candidate', candidate), ('reference', reference)]:
                    output = directory / (role+'-'+route+'.macho')
                    sentinel = output.read_bytes() if output.exists() else b'prior-output-sentinel'
                    output.write_bytes(sentinel)
                    if route == 'response':
                        response = directory / 'options.rsp'
                        response.write_text(' '.join('"'+option+'"' for option in options)+'\n')
                        flags = ['@'+str(response)]
                    else:
                        flags = options
                    command = [binary, *(['--no-fork', '--threads=1'] if role == 'candidate' else []),
                               *common, *flags, '-o', output]
                    result = run(command, cached=True)
                    if result['status'] == 0:
                        result['image'] = decode(output)
                    else:
                        assert output.read_bytes() == sentinel, (arch, label, role, result)
                    record[role] = result
                assert (record['candidate']['status'] == 0) == (record['reference']['status'] == 0), record
                if record['candidate']['status'] == 0:
                    masks = lambda role: {s[0]: s[3:5] for s in record[role]['image']['segments']}
                    assert masks('candidate') == masks('reference'), record
                    # Repeat without cache and compare every output byte with the retained result.
                    output = directory / ('candidate-'+route+'.macho')
                    retained = output.read_bytes()
                    command = record['candidate']['argv']
                    result = run(command)
                    assert result['status'] == 0 and output.read_bytes() == retained, (record, result)
                evidence.append(record)
    summary = dict(
        revision=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        candidate_sha256=hashlib.sha256(candidate.read_bytes()).hexdigest(),
        reference_version=subprocess.check_output([reference, '--version'], text=True).strip(),
        source_sha256={name: hashlib.sha256((Path(__file__).resolve().parent.parent/name).read_bytes()).hexdigest()
                       for name in ['crates/bald-args-values/src/lib.rs',
                                    'crates/bald-args-parse-macho/src/lib.rs',
                                    'crates/bald-macho-layout/src/lib.rs',
                                    'crates/bald-macho-commands/src/lib.rs']},
        cases=evidence)
    (root/'evidence.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(f'{len(evidence)} full-link pairs passed, with fresh/retained byte comparisons and failure preservation')


if __name__ == '__main__':
    main()
