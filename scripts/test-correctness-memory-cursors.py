#!/usr/bin/env python3
"""Replay LLD MEMORY cursor phases in both ELF classes, with retained controls."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('memory_contracts', ROOT / 'scripts/test-correctness-memory-contracts.py')
contracts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contracts)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cwd, cache='off'):
    command = list(map(str, command))
    p = subprocess.run(command, cwd=cwd, capture_output=True, timeout=60,
                       env=dict(os.environ, BALD_CACHE=cache, RAYON_NUM_THREADS='1'))
    return {'command': command, 'status': p.returncode, 'stdout_hex': p.stdout.hex(),
            'stderr_hex': p.stderr.hex()}


def observe(path, partial, cwd, qemu):
    data = path.read_bytes()
    info = contracts.elf(data)
    payload = bytes.fromhex(info['sections']['.query']['bytes'])
    assert len(payload) == 48
    result = {'class': info['class'], 'type': info['type'], 'query_hex': payload.hex(),
              'query': list(struct.unpack('<QQIIQQQ', payload))}
    if not partial:
        if data[4] == 2:
            phoff = struct.unpack_from('<Q', data, 32)[0]
            stride, count = struct.unpack_from('<HH', data, 54)
            headers = [struct.unpack_from('<IIQQQQQQ', data, phoff + n * stride) for n in range(count)]
            result['early'] = [(h[1], h[4]) for h in headers if h[0] == 0]
        else:
            phoff = struct.unpack_from('<I', data, 28)[0]
            stride, count = struct.unpack_from('<HH', data, 42)
            headers = [struct.unpack_from('<IIIIIIII', data, phoff + n * stride) for n in range(count)]
            result['early'] = [(h[6], h[3]) for h in headers if h[0] == 0]
        engine = [qemu] if info['class'] == 32 else []
        result['execution'] = 'qemu-i386' if engine else 'native-x86_64'
        execution = run([*engine, path], cwd)
        result['execution_exit'] = execution['status']
        result['execution_stdout_hex'] = execution['stdout_hex']
        result['execution_stderr_hex'] = execution['stderr_hex']
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path)
    ap.add_argument('--build-source')
    ap.add_argument('--qemu-i386', type=Path, required=True)
    ap.add_argument('--work', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    args.work.mkdir(parents=True, exist_ok=False)
    reference = Path(contracts.reference_lld('ld.lld'))
    candidate = args.bald.resolve() if args.bald else None
    oracle = ROOT / 'scripts/results/correctness-all-open-2026-10-26/final-B/memory-cursor-reference-input.json'
    examples = json.loads(oracle.read_text())['rows']
    report = {'build_source': args.build_source, 'candidate': str(candidate),
              'candidate_sha256': digest(candidate) if candidate else None,
              'harness_sha256': digest(__file__), 'source_oracle_sha256': digest(oracle),
              'reference': {'path': str(reference), 'sha256': digest(reference)},
              'elf32_execution': {'path': str(args.qemu_i386), 'sha256': digest(args.qemu_i386)},
              'expected_rows': 80, 'rows': []}
    for bits in [32, 64]:
        for item in examples:
            additions = [('original', False)]
            if item['shape'] == 'forward-dot':
                additions.append(('no-empty-alloc-orphans', True))
            if item['shape'] == 'ordinary':
                additions.extend([('nonalloc-tail', True), ('tbss-tail', True), ('tbss-forward-tail', True)])
            for variant, clean, early in [(variant, clean, early) for variant, clean in additions for early in [False, True]]:
                script = item['script']
                if not early:
                    script = re.sub(r' early PT_NULL[^;]+;', '', script)
                    assert 'early PT_NULL' not in script
                if variant == 'nonalloc-tail':
                    script = script.replace('} late_origin', '.note 0x880123 (INFO) : { BYTE(7) } } late_origin')
                if variant.startswith('tbss-'):
                    tail = '. = 0x509123; ' if variant == 'tbss-forward-tail' else ''
                    script = script.replace('} late_origin', tail + '.tbss 0x880123 : { *(.tbss) } >RAM } late_origin')
                    script = script.replace('end_cursor = .;', 'end_cursor = ABSOLUTE(.);')
                    # .tbss inherits :text. LLD extends that load's memory size,
                    # and qemu-i386 rejects zero-filled tails on an RX-only load.
                    # Keep these cursor fixtures executable in both ELF classes.
                    script = script.replace('text PT_LOAD FLAGS(5)', 'text PT_LOAD FLAGS(7)')
                label = f"{bits}-{item['shape']}-{variant}-{'partial' if item['partial'] else 'full'}-{'early' if early else 'late-only'}"
                work = args.work / label
                work.mkdir()
                code = 'mov $7,%ebx; mov $1,%eax; int $0x80' if bits == 32 else 'mov $7,%edi; mov $60,%eax; syscall'
                assembly = '.globl _start\n.text\n_start: ' + code + '\n'
                if variant.startswith('tbss-'):
                    assembly += '.section .tbss,"awT",@nobits\n.space 1\n'
                if item['shape'] == 'orphan':
                    assembly += '.section .orphan,"a"\n.balign 4096\n.byte 0x5a\n.space 4096\n.byte 0x6b\n'
                (work / 'entry.s').write_text(assembly)
                assert run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'], work)['status'] == 0
                if clean:
                    assert run(['objcopy', '--remove-section=.data', '--remove-section=.bss', 'entry.o'], work)['status'] == 0
                (work / 'layout.ld').write_text(script)
                flags = (['-m', 'elf_i386'] if bits == 32 else []) + (['-r'] if item['partial'] else [])
                row = {'label': label, 'bits': bits, 'shape': item['shape'], 'variant': variant,
                       'partial': item['partial'], 'early_phdr': early, 'script_hex': script.encode().hex(), 'errors': [], 'actors': {}}
                actors = [('reference', reference, 'off', 'reference')]
                if candidate:
                    linker = work / 'ld.lld'
                    linker.symlink_to(candidate)
                    actors.extend([('fresh', linker, 'off', 'fresh'),
                                   ('cache-first', linker, 'cache', 'retained'),
                                   ('cache-repeat', linker, 'cache', 'retained')])
                images = {}
                for actor, linker, cache, output in actors:
                    path = work / output
                    limits = ['--threads=1'] if actor == 'reference' else ['--no-fork', '--threads=1', '--stats']
                    command = [linker, *limits, *flags, '-T', 'layout.ld', 'entry.o', '-o', path]
                    record = run(command, work, cache)
                    record['null_link_observed'] = b'null-link' in bytes.fromhex(record['stderr_hex'])
                    if record['status']:
                        row['errors'].append(actor + ': link failed')
                    else:
                        record['image_sha256'] = digest(path)
                        record['observed'] = observe(path, item['partial'], work, args.qemu_i386)
                        images[actor] = path.read_bytes()
                        if record['observed']['class'] != bits or record['observed']['type'] != (1 if item['partial'] else 2):
                            row['errors'].append(actor + ': wrong ELF identity')
                        if not item['partial'] and record['observed']['execution_exit'] != 7:
                            stderr = bytes.fromhex(record['observed']['execution_stderr_hex']).decode(errors='replace').strip()
                            row['errors'].append(actor + ': runtime exit differs from 7' + (': ' + stderr if stderr else ''))
                    row['actors'][actor] = record
                    if actor != 'reference' and record.get('observed') != row['actors']['reference'].get('observed'):
                        row['errors'].append(actor + ': cursor payload/early PHDR/runtime differs')
                if candidate and any(images.get(actor) != images.get('fresh') for actor in ['cache-first', 'cache-repeat']):
                    row['errors'].append('fresh/cached bytes differ')
                row['matches'] = not row['errors']
                report['rows'].append(row)
    report['actual_rows'] = len(report['rows'])
    assert report['actual_rows'] == report['expected_rows']
    report['mismatches'] = sum(not row['matches'] for row in report['rows'])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ['actual_rows', 'mismatches', 'candidate_sha256']}))
    for row in report['rows']:
        if not row['matches']:
            print(row['label'], row['errors'])
    return bool(report['mismatches'])


if __name__ == '__main__':
    raise SystemExit(main())
