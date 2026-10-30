#!/usr/bin/env python3
"""Three-pair release instruction controls for F1530-F1536.

Raw profiles, inputs and logs remain in --output. Changed-layout cases validate
payloads, native startup and the corrected RELRO membership independently.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
from bench_env import controlled_environment
from bench_host import assert_no_compilers
from correctness_elf_support import Elf


def main(extra_cases=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    env = controlled_environment()
    env.update(BALD_CACHE='off', RAYON_NUM_THREADS='1')
    binaries = [args.baseline.resolve(), args.candidate.resolve()]
    report = {'counter': 'Callgrind Ir', 'build_profile': 'release/ThinLTO',
              'instruction_pairs': 3, 'limit_percent': 1, 'workers': 1, 'cache': 'off except the isolated warm INSERT control',
              'binaries': [hashlib.sha256(b.read_bytes()).hexdigest() for b in binaries], 'cases': []}

    def run(command, log):
        result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                                capture_output=True, timeout=180)
        (root / (log + '.log')).write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
        return result

    entry = '.text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
    (root / 'entry.s').write_text(entry + '.data\n.quad 9\n')
    (root / 'dense.s').write_text(entry + '.data\n.quad 9\n' + ''.join(
        f'.section .extra{i},"aw"\n.quad {i + 17}\n' for i in range(64)))
    for name in ['entry', 'dense']:
        run(['as', name + '.s', '-o', name + '.o'], 'assemble-' + name)
    cases = [('ordinary', ['entry.o'], False)]
    for name, side, anchor, binding, changed in [
        ('insert-lazy-data', 'BEFORE', '.data', 'lazy', False),
        ('insert-now-after-data', 'AFTER', '.data', 'now', False),
        ('insert-now-before-got', 'BEFORE', '.got', 'now', False),
        ('insert-now-before-data', 'BEFORE', '.data', 'now', False),
    ]:
        script = root / (name + '.ld')
        script.write_text('SECTIONS { ' + ''.join(
            f'.extra{i} : {{ *(.extra{i}) }} ' for i in range(64)) + '} INSERT ' + side + ' ' + anchor + ';')
        cases.append((name, ['-pie', '--no-dynamic-linker', '-z', 'relro', '-z', binding,
                             '-T', script.name, 'dense.o'], changed))
    warm_flags = next(flags for name, flags, _ in cases if name == 'insert-now-after-data')
    cases.append(('warm-insert-now-after-data', ['--incremental', '--stats', *warm_flags], False))
    if extra_cases is not None:
        extra_cases(root, run, cases)
    (root / 'merge.s').write_text(entry + '.section .rodata.str1.1,"aMS",@progbits,1\n' + ''.join(f'.asciz "value-{i}"\n' for i in range(2048)))
    run(['as', 'merge.s', '-o', 'merge.o'], 'assemble-merge')
    (root / 'keep.ld').write_text('ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text*) } .rodata : { KEEP(*(.rodata*)) } }')
    (root / 'gc.ld').write_text('ENTRY(_start) SECTIONS { . = 0x400000; .text : { *(.text*) } .rodata : { *(.rodata*) } }')
    for flavor in ([], ['-flavor', 'gnu']):
        tag = 'lld' if flavor else 'gnu'
        cases.extend([(tag+'-ordinary', [*flavor, 'entry.o'], False),
                      (tag+'-merge', [*flavor, 'merge.o'], False),
                      (tag+'-script-keep', [*flavor, '--gc-sections', '-T', 'keep.ld', 'merge.o'], False),
                      (tag+'-script-dead', [*flavor, '--gc-sections', '-T', 'gc.ld', 'merge.o'], True)])
    (root/'group-main.s').write_text('.weak s1\n.globl _start\n.text\n_start: mov ptr(%rip),%rax; mov (%rax),%rdi; mov $60,%eax; syscall\n.data\nptr: .quad s1\n')
    (root/'group-lib.s').write_text('.data\n.globl s1,bfn\ns1: .quad 42\nbfn: .quad 1\n')
    (root/'group-common.s').write_text('.comm s1,8,8\n')
    (root/'group-use.s').write_text('.data\n.quad added\n')
    (root/'group-def.s').write_text('.data\n.globl added\nadded: .quad 1\n')
    for part in ('main','lib','common','use','def'):
        run(['as','group-'+part+'.s','-o','group-'+part+'.o'],'assemble-group-'+part)
    run(['ld','-shared','group-lib.o','-soname','libGroup.so','-o','libGroup.so'],'build-group-library')
    cases.append(('gnu-group-common-strong', ['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',str(root),'group-main.o','--as-needed','--start-group','libGroup.so','group-common.o','group-use.o','group-def.o','--end-group'],False))
    (root/'weak-main.s').write_text((root/'group-main.s').read_text()+'.quad bfn\n')
    run(['as','weak-main.s','-o','weak-main.o'],'assemble-weak-main')
    cases.append(('lld-weak-kept', ['-flavor','gnu','-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',str(root),'weak-main.o','--as-needed','libGroup.so'],False))
    (root/'partial.s').write_text('.text\n.globl _start\n_start: lea live(%rip),%rax; movzbl (%rax),%edi; mov $60,%eax; syscall\n.section .rodata.str1.1,"aMS",@progbits,1\n'+''.join(f'.asciz "dead-{i}"\n' for i in range(2048))+'live: .asciz "*"\n')
    run(['as','partial.s','-o','partial.o'],'assemble-partial')
    cases.append(('lld-script-partial', ['-flavor','gnu','--gc-sections','-T','gc.ld','partial.o'],True))
    assert_no_compilers()
    for name, flags, changed in cases:
        row = {'name': name, 'commands': [], 'instructions': [[], []],
               'output_sha256': [[], []], 'layout_change_expected': changed}
        warm = name.startswith('warm-')
        if warm:
            for arm in [0, 1]:
                folder = root / ('warm-' + str(arm))
                folder.mkdir()
                env['BALD_CACHE'] = str(root / ('cache-' + str(arm)))
                run([binaries[arm], '--no-fork', '--threads=1', *flags, '-o', folder / 'out'],
                    name + '-seed-' + str(arm))
        for pair in range(3):
            for arm in ([0, 1] if pair % 2 == 0 else [1, 0]):
                output = root / ('warm-' + str(arm)) / 'out' if warm else root / 'out'
                env['BALD_CACHE'] = str(root / ('cache-' + str(arm))) if warm else 'off'
                flavor = flags[:2] if flags[:1] == ['-flavor'] else []
                options = flags[2:] if flavor else flags
                command = [binaries[arm], *flavor, '--no-fork', '--threads=1', *options, '-o', output]
                profile = root / f'{name}-{pair}-{arm}.callgrind'
                run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                     '--callgrind-out-file=' + str(profile), *command], profile.name)
                count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
                row['instructions'][arm].append(count)
                row['commands'].append(list(map(str, command)))
                digest = hashlib.sha256(output.read_bytes()).hexdigest()
                row['output_sha256'][arm].append(digest)
                parsed = Elf(output)
                native = subprocess.run([output], env=env, capture_output=True, timeout=10)
                assert native.returncode == 42, native
                if name.startswith(('insert-', 'warm-insert-')):
                    for i in range(64):
                        section = parsed.sections[f'.extra{i}']
                        assert parsed.section_bytes(section) == (i + 17).to_bytes(8, 'little')
                        if changed:
                            protected = any(p[0] == 0x6474e552 and p[3] <= section[3]
                                            and section[3] + section[5] <= p[3] + p[6]
                                            for p in parsed.segments)
                            assert protected, (arm, i, protected)
                if '--emit-relocs' in flags:
                    assert sum(h[1] in [4, 9] and h[2] & 2 == 0 for h in parsed.headers) == 64
        assert all(len(set(hashes)) == 1 for hashes in row['output_sha256'])
        if not changed:
            assert row['output_sha256'][0] == row['output_sha256'][1]
        before, after = map(statistics.median, row['instructions'])
        row.update(change_percent=100 * (after / before - 1), passed=after <= before * 1.01)
        report['cases'].append(row)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, row['change_percent'], row['passed'], flush=True)
    assert all(row['passed'] for row in report['cases'])


if __name__ == '__main__':
    main()
