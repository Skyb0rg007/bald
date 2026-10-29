#!/usr/bin/env python3
"""Matched optimized-binary instruction controls for round-7 fixes F1364--F1373.

Callgrind is used because this environment does not expose hardware counters.
Each unchanged-output control runs one worker with Bald caching disabled.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import uuid


def main(extra_cases=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-profile', required=True)
    parser.add_argument('--case', help='one case or a comma-separated case list')
    parser.add_argument('--samples', type=int, default=3)
    args = parser.parse_args()
    binaries = [args.baseline.resolve(), args.candidate.resolve()]
    report = {'counter': 'Callgrind Ir', 'cache': 'off except warm-* controls', 'workers': 1, 'RAYON_NUM_THREADS': '1',
              'build_profile': args.build_profile, 'limit_percent': 1,
              'binaries': {name: hashlib.sha256(path.read_bytes()).hexdigest()
                           for name, path in zip(['baseline', 'candidate'], binaries)}, 'cases': {}}
    with tempfile.TemporaryDirectory(prefix='bald-round7-bench-') as directory:
        root = Path(directory)
        env = dict(os.environ, BALD_CACHE='off', RAYON_NUM_THREADS='1')
        env.pop('LINK', None)
        env.pop('_LINK_', None)

        def run(command):
            result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                    capture_output=True, timeout=120)
            assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
            return result

        objects = []
        for i in range(32):
            source = root / f'm{i}.s'
            source.write_text(f'.globl func{i}\nfunc{i}: ret\n' +
                              ('.globl _start\n_start: ret\n' if i == 0 else '') +
                              '.section .rodata.str1.1,"aMS",@progbits,1\n' +
                              ''.join(f'.asciz "value-{j}-{i % 4}"\n' for j in range(512)))
            obj = source.with_suffix('.o')
            run(['as', source, '-o', obj])
            objects.append(obj.name)
        cases = {'small-gnu': ['m0.o'], 'merge-gnu': objects,
                 'merge-lld': ['-flavor', 'gnu', *objects]}
        demand = root / 'demand.s'
        demand.write_text('.globl _start\n_start:\n' +
                          ''.join(f'call func{i}\n' for i in range(1, 32)) + 'ret\n')
        run(['as', demand, '-o', 'demand.o'])
        filler = root / 'filler.s'
        filler.write_text('.section .unused,""\n.zero 9437184\n')
        run(['as', filler, '-o', 'filler.o'])
        run(['ar', 'rc', 'libmerge.a', *objects[1:], 'filler.o'])
        cases['archive-pipeline-gnu'] = ['demand.o', 'libmerge.a']
        for quoted in [False, True]:
            response = root / ('quoted.rsp' if quoted else 'plain.rsp')
            response.write_text(' '.join(('"-Ldir' + str(i) + '"' if quoted else '-Ldir' + str(i))
                                         for i in range(2048)) + ' m0.o')
            for lld in [False, True]:
                cases[('lld-' if lld else 'gnu-') + response.stem] = [
                    *(['-flavor', 'gnu'] if lld else []), '@' + response.name]
        aarch64 = root / 'aarch64.s'
        aarch64.write_text('.globl _start\n.text\n_start: ret\n.data\n.rept 4096\n.word _start - .\n.endr\n')
        run(['clang', '--target=aarch64-linux-gnu', '-c', aarch64, '-o', 'aarch64.o'])
        cases['aarch64-prel-gnu'] = ['aarch64.o']
        cases['aarch64-prel-lld'] = ['-flavor', 'gnu', 'aarch64.o']
        provider = root / 'provider.s'
        provider.write_text('.text\n' + ''.join(f'.globl p{i}\n.type p{i},@function\np{i}: ret\n' for i in range(2048)))
        run(['as', provider, '-o', 'provider.o'])
        run(['ld', '-shared', 'provider.o', '-o', 'libprovider.so'])
        caller = root / 'caller.s'
        caller.write_text('.globl _start\n_start: call p0; ret\n')
        run(['as', caller, '-o', 'caller.o'])
        cases['shared-dso-wide'] = ['-shared', 'caller.o', 'libprovider.so']
        cases['exe-dso-wide'] = ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', 'caller.o', 'libprovider.so']
        uniform = root / 'uniform.ld'
        uniform.write_text('SECTIONS { . = 0x400000; .text : { *(SORT_BY_NAME(.text*)) } .rodata : { *(.rodata*) } }')
        cases['uniform-sort-gnu'] = ['-T', str(uniform), *objects]
        cases['uniform-sort-lld'] = ['-flavor', 'gnu', '-T', str(uniform), *objects]
        cases['gnu-double-dash-empty'] = ['m0.o', '--']
        run(['ar', 'rc', 'libsingle.a', 'm0.o'])
        cases['gnu-library-only'] = ['-m', 'elf_x86_64', '-L.', '--whole-archive', '-lsingle']
        mode = root / 'mode.ld'
        mode.write_text('TARGET(default)')
        cases['gnu-target-default'] = ['mode.ld', *objects]
        for kind in ['comdat', 'linkonce']:
            assembly = root / (kind + '.s')
            assembly.write_text(''.join(
                (f'.section .text.f{i},"axG",@progbits,f{i},comdat\n' if kind == 'comdat'
                 else f'.section .gnu.linkonce.t.f{i},"ax",@progbits\n') +
                f'.weak f{i}\n.type f{i},@function\nf{i}: ret\n' for i in range(512)))
            run(['as', assembly, '-o', kind + '.o'])
        cases['gnu-comdat-dense'] = ['-shared', 'comdat.o']
        cases['gnu-mixed-linkonce-comdat'] = ['-shared', 'comdat.o', 'linkonce.o']
        cases['lld-comdat-dense'] = ['-flavor', 'gnu', '-shared', 'comdat.o']
        raw = root / 'raw.ld'
        raw.write_text('SECTIONS { .text 0x1000 : { *(.text) } .rodata : { *(.rodata*) } }')
        cases['raw-binary-gnu'] = ['-T', raw.name, '--oformat=binary', 'm0.o']
        cases['raw-ihex-gnu'] = ['-T', raw.name, '--oformat=ihex', 'm0.o']
        insert = root / 'insert.ld'
        insert.write_text('SECTIONS { . = ALIGN(0x1000); .ins : { *(.extra) } } INSERT BEFORE .text;')
        cases['gnu-insert-reflow'] = ['-T', insert.name, *objects]
        (root / 'libSystem.tbd').write_text('--- !tapi-tbd-v3\narchs: [ x86_64 ]\nplatform: macosx\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - archs: [ x86_64 ]\n    symbols: [ dyld_stub_binder ]\n...\n')
        for name, weak in [('macho-strong', False), ('macho-weak-a', True), ('macho-weak-b', True)]:
            source = root / (name + '.s')
            source.write_text('.text\n' + ''.join(
                f'.globl _f{i}\n' + (f'.weak_definition _f{i}\n' if weak else '') +
                f'_f{i}:\nmovl ${i % 31},%eax\nret\n' for i in range(512)) + '.subsections_via_symbols\n')
            run(['clang', '--target=x86_64-apple-macos11', '-c', source, '-o', name + '.o'])
        macho_flags = ['-arch', 'x86_64', '-platform_version', 'macos', '11.0', '11.0', '-e', '_f0']
        cases['macho-strong-dense'] = [*macho_flags, 'macho-strong.o', 'libSystem.tbd']
        cases['macho-weak-dense'] = [*macho_flags, 'macho-weak-a.o', 'macho-weak-b.o', 'libSystem.tbd']
        cases['macho-weak-gc'] = [*macho_flags, '-dead_strip', 'macho-weak-a.o', 'macho-weak-b.o', 'libSystem.tbd']
        for index, binary in enumerate(binaries):
            folder = root / ('bin' + str(index))
            folder.mkdir()
            (folder / 'ld64.lld').symlink_to(binary)
            (folder / 'lld-link').symlink_to(binary)
        pe = root / 'pe.c'
        pe.write_text('int mainCRTStartup(void){return 42;}')
        run(['clang', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O1', '-c', pe.name, '-o', 'pe.obj'])
        pe_flags = ['/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console', 'pe.obj']
        cases['pe-simple'] = pe_flags
        cases['pe-debug'] = [*pe_flags, '/debug', '/pdb:' + str(root / 'out.pdb')]
        hot = root / 'hot.s'
        hot.write_text('.globl _start\n_start: ret\n.data\n.quad 1\n')
        run(['as', hot.name, '-o', 'hot.o'])
        cases['warm-unchanged'] = ['hot.o']
        cases['warm-content-edit'] = ['hot.o']
        if extra_cases is not None:
            extra_cases(root, run, cases)
        for case, options in cases.items():
            if args.case and case not in args.case.split(','):
                continue
            counts = [[], []]
            expected = None
            warm = case.startswith('warm-')
            if warm:
                for index, binary in enumerate(binaries):
                    folder = root / ('bin' + str(index))
                    env['BALD_CACHE'] = str(root / ('cache' + str(index)))
                    run([binary, '--no-fork', '--threads=1', '--incremental', *options, '-o', folder / 'out'])
                env['BALD_CACHE'] = 'off' 
            for sample in range(args.samples):
                if warm:
                    expected = None
                    if case == 'warm-content-edit':
                        hot.write_text('.globl _start\n_start: ret\n.data\n.quad ' + str(sample + 3) + '\n')
                        run(['as', hot.name, '-o', 'hot.o'])
                for index in ([0, 1] if sample % 2 == 0 else [1, 0]):
                    counter = root / 'counter'
                    output = root / ('bin' + str(index)) / 'out' if warm else root / 'out'
                    env['BALD_CACHE'] = str(root / ('cache' + str(index))) if warm else 'off'
                    binary = root / ('bin' + str(index)) / ('lld-link' if case.startswith('pe-') else 'ld64.lld') if case.startswith(('macho-', 'pe-')) else binaries[index]
                    run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                         '--callgrind-out-file=' + str(counter), binary,
                         *(options[:2] if options[:1] == ['-flavor'] else []),
                         * ([] if case.startswith('wasm-') else ['--no-fork']), '--threads=1', *(['--incremental'] if warm else []),
                         *(['/out:' + str(output)] if case.startswith('pe-') else ['-o', output]),
                         *(options[2:] if options[:1] == ['-flavor'] else options)])
                    count = int(re.search(r'^summary: (\d+)', counter.read_text(), re.M)[1])
                    counts[index].append(count)
                    image = output.read_bytes()
                    if case.startswith('pe-debug'):
                        at = image.index(b'RSDS') + 4
                        guid = uuid.UUID(bytes_le=image[at:at + 16])
                        summary = run(['llvm-pdbutil', 'dump', '-summary', root / 'out.pdb']).stdout.decode()
                        assert str(guid).upper() in summary.upper()
                        image = image[:at] + bytes(16) + image[at + 16:]
                    if expected is None:
                        expected = image
                    assert image == expected, (case, len(expected), len(image), [(at,a,b) for at,(a,b) in enumerate(zip(expected,image)) if a!=b][:24])
            before, after = map(statistics.median, counts)
            report['cases'][case] = {'baseline': counts[0], 'candidate': counts[1],
                                     'change_percent': 100 * (after / before - 1)}
            print(case, f'{100 * (after / before - 1):+.3f}%', flush=True)
            report['cases'][case]['passed'] = after <= before * 1.01
            if case.startswith('pe-debug'):
                report['cases'][case]['normalization'] = 'CodeView policy GUID only; independently checked against the generated PDB'
            report['cases'][case]['cache'] = 'on, isolated per binary' if warm else 'off'
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + '\n')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    assert all(case['passed'] for case in report['cases'].values()), report['cases']


if __name__ == '__main__':
    main()
