#!/usr/bin/env python3
"""F285/F286/F288 current-reader/reference parity and optional full CLI checks."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    return subprocess.run(list(map(str, args)), capture_output=True, timeout=180)


def checked(args):
    result = run(args)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--work-dir', type=Path)
    args = parser.parse_args()
    work = args.work_dir or Path(tempfile.mkdtemp(prefix='bald-temporal-grammar-'))
    work.mkdir(parents=True, exist_ok=True)
    probe = work / 'probe'
    (probe / 'src').mkdir(parents=True, exist_ok=True)
    (probe / 'Cargo.toml').write_text('[package]\nname="temporal-repair-probe"\nversion="0.0.0"\nedition="2024"\n[dependencies]\nbald-temporal-profile={path=' + json.dumps(str(ROOT / 'crates/bald-temporal-profile')) + '}\n')
    (probe / 'src/main.rs').write_bytes((ROOT / 'scripts/results/correctness-temporal-numbers-2026-10-25/probe.rs').read_bytes())
    checked(['cargo', 'build', '--release', '--offline', '--manifest-path', probe / 'Cargo.toml'])
    binary = probe / 'target/release/temporal-repair-probe'
    lld = reference_lld('ld.lld')
    profiles = []
    reports = ['numbers', 'filtering', 'blocks']
    for report in reports:
        evidence = json.loads((ROOT / f'scripts/results/correctness-temporal-{report}-2026-10-25/evidence.json').read_text())
        for i, row in enumerate(evidence['cases']):
            data = bytes.fromhex(row['profile_hex']) if 'profile_hex' in row else row['profile'].encode()
            profiles.append((f'{report}-{i}', data))
    (work / 'input.s').write_bytes(b''.join(b'.section .text.' + n + b',"ax"\n.globl ' + n + b'\n' + n + b': ret\n' for n in [b'cold', b'foo', b'bar', b'baz']) + b'.section .text.entry,"ax"\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n')
    checked(['clang', '-c', work / 'input.s', '-o', work / 'input.o'])
    accepted = rejected = full = 0
    for label, data in profiles:
        d = work / label
        d.mkdir(exist_ok=True)
        text = d / 'profile.txt'
        indexed = d / 'profile.profdata'
        text.write_bytes(data)
        merge = run(['llvm-profdata', 'merge', text, '-o', indexed])
        candidate = run([binary, text])
        assert (candidate.returncode == 0) == (merge.returncode == 0), (label, candidate.stderr, merge.stderr)
        if merge.returncode:
            rejected += 1
            if args.bald:
                result = run([args.bald, '-flavor', 'ld.lld', work / 'input.o', '--irpgo-profile=' + str(text), '--bp-startup-sort=function', '-o', d / 'invalid'])
                assert result.returncode != 0 and not (d / 'invalid').exists(), (label, result.stderr)
            continue
        accepted += 1
        expected = checked([binary, indexed])
        assert candidate.stdout == expected, (label, candidate.stdout, expected)
        if args.bald:
            # Compare names by address: ELF header and segment policies can differ.
            def order(path):
                return [line.split()[-1] for line in checked(['nm', '-n', path]).splitlines() if len(line.split()) == 3 and line.split()[1] in [b't', b'T']]
            for linker, name in [(lld, 'reference'), (args.bald, 'candidate')]:
                orders = []
                for profile in [text, indexed]:
                    image = d / (name + profile.suffix)
                    flags = ['-flavor', 'ld.lld'] if name == 'candidate' else []
                    command = [linker, *flags, work / 'input.o', '--irpgo-profile=' + str(profile), '--bp-startup-sort=function', '-o', image]
                    checked(command)
                    checked([image])
                    first = image.read_bytes()
                    checked(command)
                    assert image.read_bytes() == first, label
                    orders.append(order(image))
                assert orders[0] == orders[1], (label, name, orders)
            # Candidate and reference balanced partition algorithms are compared
            # separately through text/indexed parity, not assumed interchangeable.
            # Rewrite a single profile pathname between cases: the retained
            # output must observe edits rather than reuse stale ordering.
            edited = work / 'edited-profile.txt'
            edited.write_bytes(data)
            retained = work / 'retained.elf'
            command = [args.bald, '-flavor', 'ld.lld', work / 'input.o',
                       '--irpgo-profile=' + str(edited), '--bp-startup-sort=function', '-o', retained]
            checked(command)
            checked([retained])
            assert order(retained) == order(d / 'candidate.txt'), label
            first = retained.read_bytes()
            checked(command)
            assert retained.read_bytes() == first, label
            full += 1
    print(json.dumps(dict(accepted=accepted, rejected=rejected, full_link_cases=full, work_dir=str(work))))


if __name__ == '__main__':
    main()
