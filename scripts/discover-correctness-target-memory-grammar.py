#!/usr/bin/env python3
"""Reproduce target-name and MEMORY field grammar discrepancies, with controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from reference_lld import reference_lld


def run(command):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=60,
                          env={**os.environ, 'BALD_CACHE': '0'})


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--suite', choices=['targets', 'memory'], required=True)
    parser.add_argument('--build-source', required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    source = out / 'entry.s'
    source.write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n.section .note.GNU-stack,"",@progbits\n')
    obj = out / 'entry.o'
    compile_command = ['clang', '-c', source, '-o', obj]
    compiled = run(compile_command)
    assert compiled.returncode == 0, compiled.stderr
    # expected GNU, LLD, candidate acceptance respectively.
    targets = [
        ('OUTPUT_FORMAT(elf64-x86-64-bogus)', (False, False, True)),
        ('OUTPUT_FORMAT(bogus-x86-64)', (False, False, True)),
        ('OUTPUT_ARCH(bogus-x86-64)', (False, True, True)),
        ('OUTPUT_ARCH(i386:x86-64-bogus)', (False, True, True)),
        ('OUTPUT_ARCH(/* ) */ i386:x86-64)', (True, True, True)),
        ('OUTPUT_ARCH(i386:x86-64 /* ) */)', (True, True, False)),
        ('OUTPUT_FORMAT(elf64-x86-64)', (True, True, True)),
        ('OUTPUT_ARCH(i386:x86-64)', (True, True, True)),
        ('OUTPUT_ARCH("i386:x86-64")', (True, True, True)),
        ('', (True, True, True)),
        ('OUTPUT_FORMAT(unknown)', (False, False, False)),
    ]
    memory = [
        ('LENGTH = 0x10000, ORIGIN = 0x400000', (False, False, True)),
        ('ORIGIN = 0x400000, ORIGIN = 0x800000, LENGTH = 0x10000', (False, False, True)),
        ('ORIGIN = 0x400000, LENGTH = 0x10000, LENGTH = 0x20000', (False, False, True)),
        ('ORIGIN = 0x400000 LENGTH = 0x10000', (True, False, True)),
        ('ORIGIN = 0x400000, LENGTH = 0x10000', (True, True, True)),
        ('org = 0x400000, len = 0x10000', (True, True, True)),
        ('o = 0x400000, l = 0x10000', (True, True, True)),
    ]
    refs = {'ld': Path('/usr/bin/ld'), 'ld.lld': Path(reference_lld('ld.lld'))}
    cases = []
    for flavor, ref in refs.items():
        candidate = out / flavor
        candidate.unlink(missing_ok=True)
        candidate.symlink_to(bald)
        for include in [False, True]:
            for directive, expected in targets if args.suite == 'targets' else memory:
                case = out / f'case-{len(cases):03d}'
                case.mkdir(exist_ok=True)
                layout = '\nSECTIONS { . = 0x400000; .text : { *(.text) } }\n'
                if args.suite == 'memory':
                    directive = 'MEMORY { R (rx) : ' + directive + ' }'
                    layout = '\nSECTIONS { .text : { *(.text) } > R }\n'
                script = case / 'layout.ld'
                if include:
                    inc = case / 'directive.inc'
                    inc.write_text(directive + '\n')
                    script.write_text(f'INCLUDE "{inc}"\n' + layout)
                else:
                    script.write_text(directive + layout)
                results = {}
                for label, tool, accept in [('reference', ref, expected[flavor == 'ld.lld']),
                                             ('candidate', candidate, expected[2])]:
                    image = case / label
                    image.unlink(missing_ok=True)
                    command = [tool, '-T', script, obj, '-o', image]
                    linked = run(command)
                    result = {'command': list(map(str, command)), 'status': linked.returncode,
                              'stderr': linked.stderr.decode(errors='replace'), 'published': image.exists()}
                    assert (linked.returncode == 0) == accept, (directive, flavor, label, result)
                    assert image.exists() == accept, result
                    if accept:
                        result['sha256'] = sha(image)
                        result['runtime_exit'] = run([image]).returncode
                        assert result['runtime_exit'] == 7, result
                        result['elf'] = run(['readelf', '-hSW', image]).stdout.decode()
                    results[label] = result
                cases.append({'flavor': flavor, 'include': include, 'directive': directive,
                              'script': script.read_text(), 'results': results})
    record = {'build_source': args.build_source, 'suite': args.suite,
              'environment_override': {'BALD_CACHE': '0'},
              'candidate_sha256': sha(bald), 'compile_command': list(map(str, compile_command)),
              'assembly': source.read_text(), 'tools': {str(p): {'sha256': sha(p),
                  'version': run([p, '--version']).stdout.decode()} for p in [bald, *refs.values()]},
              'cases': cases}
    (out / 'results.json').write_text(json.dumps(record, indent=2) + '\n')
    mismatches = sum((c['results']['reference']['status'] == 0) !=
                     (c['results']['candidate']['status'] == 0) for c in cases)
    print(f'{len(cases)} pairs: {mismatches} acceptance discrepancies, {len(cases) - mismatches} controls')


if __name__ == '__main__':
    main()
