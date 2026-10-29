#!/usr/bin/env python3
"""Matched release instruction controls for oldest20 format and option repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import struct
import subprocess
from bench_env import controlled_environment
from correctness_completion_support import macho
from reference_lld import reference_lld


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--frontend', choices=['native', 'universal'], required=True)
    p.add_argument('--cpu', type=int, default=27)
    p.add_argument('--samples', type=int, default=15)
    a = p.parse_args()
    root = a.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {a.cpu})
    env = controlled_environment()
    env.update(BALD_CACHE='off', ZERO_AR_DATE='1')
    env.pop('LINK', None)
    env.pop('_LINK_', None)

    def run(command, success=True):
        r = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
        if success:
            assert r.returncode == 0, (command, r.stderr.decode(errors='replace'))
        return r

    def obj(name, text, target='x86_64-linux-gnu'):
        source = root / (name + '.s')
        source.write_text(text)
        output = source.with_suffix('.o')
        run(['clang', '--target=' + target, '-c', source, '-o', output])
        return output

    entry = obj('entry', '.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n')
    raw = obj('raw', '.section .rodata,"a"\n.byte 0x10\n.text\n.globl _start\n_start:.byte 0x11,0x11\n.section .rwx,"awx"\n.byte 0x44\n.data\n.byte 0x22\n')
    remaps = root / 'remaps.txt'
    remaps.write_text(''.join(f'unused{i}.o=entry.o\n' for i in range(128)) + 'logical.o=entry.o\n')
    tls = root / 'tls.c'
    tls.write_text('_Thread_local int tl=5; int get(void){return tl;}')
    tlsobj = tls.with_suffix('.o')
    run(['clang', '--target=wasm32', '-O1', '-matomics', '-mbulk-memory', '-c', tls, '-o', tlsobj])
    pe = obj('pe', '.text\n.globl DllMainCRTStartup\nDllMainCRTStartup:mov $1,%eax;ret\n', 'x86_64-w64-mingw32')
    importer = obj('importer', '.text\n.globl mainCRTStartup\nmainCRTStartup:call ExitProcess\n', 'x86_64-w64-mingw32')
    cases = [('gnu-remap-128', 'ld', 'elf', ['logical.o'], ['--remap-inputs-file=' + str(remaps)], 'elf'),
             ('lld-remap-128', 'ld.lld', 'elf', ['logical.o'], ['--remap-inputs-file=' + str(remaps)], 'elf'),
             ('lld-raw-rwx', 'ld.lld', 'elf', [raw], ['--oformat=binary'], 'raw'),
             ('gnu-mingw-builtin-search', 'x86_64-w64-mingw32-ld', 'pe', [importer, '-lkernel32'], ['--build-id=none'], 'pe'),
             ('gnu-dll-default-name', 'x86_64-w64-mingw32-ld', 'pe', [pe], ['--shared', '--build-id=none'], 'default'),
             ('lld-dll-default-name', 'ld.lld', 'pe', [pe], ['-m', 'i386pep', '--shared', '--build-id=none'], 'default')]
    for entry_flag in ['--no-entry', '--entry=__stack_pointer']:
        cases.append(('wasm-tls-' + entry_flag.split('=')[-1].lstrip('-'), 'wasm-ld', 'wasm', [tlsobj],
                      [entry_flag, '--shared-memory', '--max-memory=131072', '--export=get', '--export=__wasm_init_tls'], 'wasm'))
    for arch in ['arm64', 'x86_64']:
        strings = obj('strings-' + arch, '.text\n.globl _main\n_main:ret\n.section __TEXT,__cstring,cstring_literals\n' +
                      ''.join(f'l{i}:.asciz "string{i}"\n' for i in range(256)) +
                      '.section __TEXT,__custom,cstring_literals\n' + ''.join(f'c{i}:.asciz "string{i}"\n' for i in range(256)) +
                      '.data\n.quad l0,c0\n.subsections_via_symbols\n', arch + '-apple-macos13')
        for separate in [False, True]:
            flags = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-static', '-e', '_main', '-no_uuid', '-no_fixup_chains']
            if separate:
                flags += ['--separate-cstring-literal-sections']
            cases.append(('macho-' + arch + ('-separate' if separate else '-default'), 'ld64.lld', 'macho', [strings], flags, 'macho'))
    report = {'phase': 'performance', 'counter': 'instructions:u', 'pairs': a.samples, 'cpu': a.cpu,
              'frontend': a.frontend, 'strict_limit_percent': 1,
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'harness_sha256': digest(Path(__file__)), 'dependencies': {n: digest(Path(__file__).with_name(n)) for n in
                  ['bench_env.py', 'correctness_completion_support.py', 'reference_lld.py']},
              'inputs': {q.name: digest(q) for q in root.iterdir() if q.is_file()}, 'manifests': {}, 'rows': []}
    drivers = {}
    for arm in ['baseline', 'candidate']:
        manifest_path = getattr(a, arm + '_manifest').resolve()
        manifest = json.loads(manifest_path.read_text())
        assert manifest['profile'] == 'release'
        for name, item in manifest['binaries'].items():
            assert digest(getattr(a, arm).resolve() / name) == item['sha256']
        report['manifests'][arm] = {'path': str(manifest_path), 'sha256': digest(manifest_path), 'data': manifest}
        for kind in ['elf', 'pe', 'wasm', 'macho']:
            folder = root / arm / kind
            folder.mkdir(parents=True)
            for flavor in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld', 'wasm-ld', 'ld64.lld']:
                path = folder / flavor
                path.symlink_to(getattr(a, arm).resolve() / ('bald' if a.frontend == 'universal' else 'bald-' + kind))
                drivers[arm, kind, flavor] = path

    def facts(kind, path):
        if kind == 'elf':
            assert run([path], success=False).returncode == 42
            return {'exit': 42}
        if kind == 'raw':
            return {'bytes': path.read_bytes().hex()}
        if kind == 'macho':
            image = macho(path)
            pointers = struct.unpack_from('<2Q', image['sections']['__DATA', '__data'][3])
            return {'cstring_bytes': sum(row[1] for row in image['sections'].values() if row[2] & 255 == 2),
                    'folded': pointers[0] == pointers[1], 'cstring_sections': sorted(str(name) for name, row in image['sections'].items() if row[2] & 255 == 2)}
        if kind == 'wasm':
            script = 'const fs=require("fs");const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1]))).exports;e.__wasm_init_tls(65536);console.log(e.get());'
            assert run(['node', '-e', script, path]).stdout.strip() == b'5'
            return {'tls_runtime_value': 5}
        imports = run(['llvm-readobj', '--coff-imports', path]).stdout.decode()
        data = path.read_bytes()
        at = struct.unpack_from('<I', data, 60)[0]
        return {'dll': bool(struct.unpack_from('<H', data, at + 22)[0] & 0x2000), 'kernel32': 'KERNEL32.dll' in imports}

    rng = random.Random(12801300)
    for case, flavor, kind, objects, flags, fact_kind in cases:
        oracle = '/usr/bin/ld' if flavor == 'ld' else 'x86_64-w64-mingw32-ld' if flavor == 'x86_64-w64-mingw32-ld' else reference_lld(flavor)
        output = root / 'image'
        default = fact_kind == 'default'
        def result_path(arm):
            return root / ('a.dll' if kind == 'pe' and flavor == 'ld.lld' and arm != 'baseline' else 'a.exe') if default else output
        ref_command = [oracle, *flags, *objects, *([] if default else ['-o', output])]
        run(ref_command)
        expected = facts('pe' if default else fact_kind, result_path('reference'))
        samples = {'baseline': [], 'candidate': []}
        observed, hashes, commands = {}, {}, {}
        for pair in range(a.samples):
            order = ['baseline', 'candidate']
            rng.shuffle(order)
            for arm in order:
                command = [drivers[arm, kind, flavor], *([] if kind == 'wasm' else ['--no-fork']), '--threads=1', *flags, *objects, *([] if default else ['-o', output])]
                if pair == 0:
                    run(command)
                log = root / f'{case}-{pair}-{arm}.perf'
                result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command])
                (root / f'{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                assert count > 0
                samples[arm].append(count)
                artifact = result_path(arm)
                hashes[arm] = digest(artifact)
                commands[arm] = list(map(str, command))
                if pair == 0:
                    observed[arm] = facts('pe' if default else fact_kind, artifact)
                if arm == 'candidate':
                    assert observed[arm] == expected, (case, observed[arm], expected)
        medians = {arm: statistics.median(counts) for arm, counts in samples.items()}
        change = (medians['candidate'] / medians['baseline'] - 1) * 100
        report['rows'].append({'case': case, 'samples': samples, 'medians': medians, 'percent_change': change,
                               'pass': medians['candidate'] * 100 < medians['baseline'] * 101,
                               'reference_command': list(map(str, ref_command)), 'reference_facts': expected,
                               'arm_facts': observed, 'output_sha256': hashes, 'commands': commands})
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, f'{change:+.5f}%', flush=True)
    report['pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
