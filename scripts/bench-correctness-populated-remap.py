#!/usr/bin/env python3
"""RV32/RV64 CALL_PLT relaxation controls with 1024 nonzero symbol remaps."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess

from bench_env import controlled_environment
from correctness_elf_support import Elf
from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    environment = controlled_environment()
    environment['BALD_CACHE'] = 'off'
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=90)
        assert result.returncode == 0, str(command) + '\n' + result.stderr.decode(errors='replace')
        return result

    for arm, alias in [('baseline', 'base'), ('candidate', 'cand')]:
        folder = root / alias
        folder.mkdir(exist_ok=True)
        for mode in ['ld', 'ld.lld']:
            driver = folder / mode
            driver.unlink(missing_ok=True)
            driver.symlink_to(binaries[arm])
            drivers[arm, mode] = driver

    def facts(path, bits, input_size):
        image = Elf(path)
        assert image.wide == (bits == 64)
        symbols = image.symbols()
        text = image.section_bytes(image.sections['.text'])
        start = image.sections['.text'][3]
        assert len(text) == 1024 * 4 + 16 and len(text) < input_size
        target = symbols['target'][0]
        for index in range(1024):
            word = struct.unpack_from('<I', text, index * 4)[0]
            assert word & 0x7f == 0x6f and (word >> 7) & 31 == 1
            immediate = ((word >> 31) << 20 | ((word >> 21) & 0x3ff) << 1
                         | ((word >> 20) & 1) << 11 | ((word >> 12) & 0xff) << 12)
            if immediate & (1 << 20):
                immediate -= 1 << 21
            assert start + index * 4 + immediate == target
            assert symbols['site' + str(index)][0] == start + index * 4
        assert symbols['_start'][0] == start
        return {'bits': bits, 'input_text_size': input_size, 'relaxed_text_size': len(text),
                'deleted_bytes': input_size - len(text), 'verified_jal_calls': 1024,
                'verified_symbol_offsets': 1024}

    report = {'counter': 'instructions:u', 'cpu': args.cpu, 'smoke_only': args.smoke,
              'matched_pairs': 0 if args.smoke else args.samples,
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'artifacts': {arm: {'path': str(binary), 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()}
                            for arm, binary in binaries.items()}, 'rows': [], 'inputs': {}}
    for bits in [32, 64]:
        source = root / f'rv{bits}.s'
        source.write_text('.option norvc\n.option relax\n.text\n.globl _start\n_start:\n'
                          + ''.join(f'.globl site{i}\nsite{i}:call target\n' for i in range(1024))
                          + 'li a7,93\necall\n.globl target\ntarget:li a0,42\nret\n'
                          + '.section .note.GNU-stack,"",@progbits\n')
        obj = source.with_suffix('.o')
        run(['llvm-mc', f'-triple=riscv{bits}-linux-gnu', '-mattr=+relax', '-filetype=obj', source, '-o', obj])
        original = Elf(obj)
        input_size = original.sections['.text'][5]
        assert input_size == 1024 * 8 + 16
        rows = original.section_bytes(original.sections['.rela.text'])
        types = [info & (0xffffffff if bits == 64 else 255)
                 for _, info, _ in struct.iter_unpack('<QQq' if bits == 64 else '<IIi', rows)]
        assert types.count(19) == 1024 and types.count(51) == 1024
        report['inputs'][obj.name] = {'sha256': hashlib.sha256(obj.read_bytes()).hexdigest(),
                                    'CALL_PLT': 1024, 'RELAX': 1024}
        for mode in ['ld', 'ld.lld']:
            reference = 'riscv64-linux-gnu-ld' if mode == 'ld' else reference_lld('ld.lld')
            ref_path = root / f'reference-rv{bits}-{mode}.out'
            flags = ['-m', f'elf{bits}lriscv', '--relax', '-e', '_start']
            run([reference, *flags, obj, '-o', ref_path])
            expected = facts(ref_path, bits, input_size)
            row = {'bits': bits, 'mode': mode, 'samples': {arm: [] for arm in binaries},
                   'commands': {}, 'facts': {}, 'reference': expected,
                   'reference_tool': str(reference),
                   'reference_sha256': hashlib.sha256(Path(shutil.which(str(reference))).read_bytes()).hexdigest()}
            for pair in range(1 if args.smoke else args.samples):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    output = root / f'{"base" if arm == "baseline" else "cand"}-rv{bits}-{mode}.out'
                    command = [drivers[arm, mode], '--no-fork', '--threads=1', *flags, obj, '-o', output]
                    log = root / f'rv{bits}-{mode}-{pair}-{arm}.perf'
                    if args.smoke:
                        run(command)
                    else:
                        run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u', '-o', log, '--', *command])
                        row['samples'][arm].append(int(re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)[1]))
                    row['commands'][arm] = list(map(str, command))
                    row['facts'][arm] = facts(output, bits, input_size)
                    assert row['facts'][arm] == expected
                    if pair == (0 if args.smoke else args.samples - 1):
                        runtime = subprocess.run([f'qemu-riscv{bits}-static', str(output)], capture_output=True, timeout=90)
                        assert runtime.returncode == 42, runtime.stderr
                        row['facts'][arm]['runtime_exit'] = 42
            if not args.smoke:
                row['percent_change'] = (statistics.median(row['samples']['candidate']) /
                                         statistics.median(row['samples']['baseline']) - 1) * 100
                row['pass'] = row['percent_change'] < 1
            report['rows'].append(row)
            (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
            print(bits, mode, 'smoke passed' if args.smoke else f'{row["percent_change"]:+.6f}%', flush=True)


if __name__ == '__main__':
    main()
