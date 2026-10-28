#!/usr/bin/env python3
"""Paired valid F1058 re-place control; instructions:u, proven patch routes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
import time
from bench_env import controlled_environment
from correctness_completion_support import elf
from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked(command, environment=None):
    result = subprocess.run(list(map(str, command)), env=environment, capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result


def frames(path):
    image = elf(path)
    symtab, symbols = image['sections']['.symtab']
    _, names = image['sections']['.strtab']
    functions = {}
    for offset in range(0, len(symbols), 24):
        name, _, _, _, value, _ = struct.unpack_from('<IBBHQQ', symbols, offset)
        label = names[name:].split(b'\0', 1)[0]
        if label.startswith(b'f') and label[1:].isdigit():
            functions[value] = label.decode()
    header, data = image['sections']['.eh_frame']
    result = []
    at = 0
    while at + 8 <= len(data):
        size, identity = struct.unpack_from('<II', data, at)
        if not size:
            break
        end = at + size + 4
        if end > len(data):
            raise RuntimeError('invalid output unwind record')
        if identity:
            displacement, extent = struct.unpack_from('<iI', data, at + 8)
            if extent:
                pc = header[3] + at + 8 + displacement
                if pc not in functions or data[at + 16] != 0:
                    raise RuntimeError('unexpected live FDE or augmentation')
                result.append((functions[pc], extent, data[at + 17:end].rstrip(b'\0').hex()))
        at = end
    return sorted(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True, type=Path)
    parser.add_argument('--candidate', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--cpu', required=True, type=int)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--warmups', type=int, default=3)
    parser.add_argument('--fdes', type=int, default=4096)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.work.resolve()
    root.mkdir(parents=True, exist_ok=True)
    start = root/'start.s'
    start.write_text('.globl _start\n_start: call f0\nxor %edi,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    checked(['clang', '-c', start, '-o', root/'start.o'])
    variants = {}
    for value in [8, 16]:
        source = root/f'edit-{value}.s'
        source.write_text(''.join(f'.globl f{i}\nf{i}:\n.cfi_startproc\n.cfi_def_cfa_offset {value}\nret\n.cfi_endproc\n'
                                 for i in range(args.fdes)) + '.section .note.GNU-stack,"",@progbits\n')
        output = source.with_suffix('.o')
        checked(['clang', '-c', source, '-o', output])
        variants[value] = output.read_bytes()
    environment = controlled_environment()
    arms = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    commands, environments, rows = {}, {}, {arm: [] for arm in arms}
    report = {'binaries': {arm: {'path': str(binary), 'sha256': digest(binary)} for arm, binary in arms.items()},
              'cpu': args.cpu, 'samples': args.samples, 'fdes': args.fdes,
              'inputs': {str(path.name): digest(path) for path in root.glob('*.o')},
              'schedule': [], 'rows': rows, 'metric': 'instructions:u', 'limit': 1.01,
              'priming': 'Each measured edit starts from a fresh full link of the opposite CFI variant; priming is outside perf. This avoids inherited finite re-place append capacity.'}
    for arm, binary in arms.items():
        folder = root/arm
        folder.mkdir(exist_ok=True)
        (folder/'edit.o').write_bytes(variants[8])
        commands[arm] = [binary, '--no-fork', '--threads=1', '--stats', '--incremental', '--eh-frame-hdr',
                         root/'start.o', folder/'edit.o', '-o', folder/'out']
        environments[arm] = dict(environment, BALD_CACHE=str(folder/'cache'))
        checked(commands[arm], environments[arm])
    for sample in range(args.warmups + args.samples):
        value = 16 if sample % 2 == 0 else 8
        order = ['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']
        report['schedule'].append({'sample': sample - args.warmups, 'value': value, 'order': order})
        for arm in order:
            folder = root/arm
            # Re-place appends moved EH records to finite capacity. Measure
            # one valid edit from identical fresh state, never its fallback.
            for saved in folder.glob('cache*'):
                saved.unlink()
            (folder/'out').unlink(missing_ok=True)
            (folder/'edit.o').write_bytes(variants[8 if value == 16 else 16])
            primed = checked(commands[arm], environments[arm])
            prime_stderr = primed.stderr.decode(errors='replace')
            if 'replace-write:' in prime_stderr or 'null-link:' in prime_stderr:
                raise RuntimeError('priming did not perform a fresh full link')
            (folder/'edit.o').write_bytes(variants[value])
            counter = folder/'perf.csv'
            command = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counter, '--', *commands[arm]]
            begin = time.perf_counter_ns()
            result = checked(command, environments[arm])
            wall = (time.perf_counter_ns() - begin) / 1e6
            stderr = result.stderr.decode(errors='replace')
            if 'bald: replace-write:' not in stderr or 're-place declined:' in stderr or 'null-link:' in stderr:
                raise RuntimeError('valid edit did not use actual unwind re-place: ' + stderr)
            counts = [line.split(',')[0] for line in counter.read_text().splitlines() if ',instructions:u,' in line]
            if len(counts) != 1 or not counts[0].isdigit():
                raise RuntimeError('missing instruction counter')
            if sample >= args.warmups:
                rows[arm].append({'instructions': int(counts[0]), 'wall_ms': wall, 'stderr': stderr,
                                  'output_sha256': digest(folder/'out'), 'priming_stderr': prime_stderr})
    proof = {}
    for arm in arms:
        folder = root/arm
        full = [*commands[arm][:-1], folder/'fresh']
        checked(full, dict(environment, BALD_CACHE='off'))
        actual, fresh = frames(folder/'out'), frames(folder/'fresh')
        if len(actual) != args.fdes or actual != fresh:
            raise RuntimeError('retained/fresh live FDE semantics mismatch')
        checked([folder/'out'])
        proof[arm] = {'actual_patch_samples': len(rows[arm]), 'live_fdes': len(actual),
                      'fresh_semantics_match': True, 'runtime_status': 0}
    reference = root/'reference'
    checked([reference_lld('ld.lld'), '--eh-frame-hdr', root/'start.o', root/'candidate'/'edit.o', '-o', reference])
    if frames(reference) != frames(root/'candidate'/'fresh'):
        raise RuntimeError('reference live FDE semantics mismatch')
    checked([reference])
    report['proofs'] = proof
    report['reference_runtime_status'] = 0
    report['medians'] = {arm: statistics.median(row['instructions'] for row in values) for arm, values in rows.items()}
    report['candidate_over_baseline'] = report['medians']['candidate'] / report['medians']['baseline']
    report['pass'] = report['candidate_over_baseline'] <= report['limit']
    (root/'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ['medians', 'candidate_over_baseline', 'pass', 'proofs']}))
    if not report['pass']:
        raise SystemExit('valid EH patch exceeded instruction limit')


if __name__ == '__main__':
    main()
