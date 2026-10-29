#!/usr/bin/env python3
"""Paired option/exclusion controls, with explicit corrected-baseline differences."""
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
import tarfile
from bench_env import controlled_environment
from correctness_elf_support import Elf
from reference_lld import reference_lld


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def excluded_comparison(path, arm):
    """Remove only the frozen baseline's256 spurious unused UND WEAK rows."""
    assert arm in ['baseline', 'candidate']
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', data)
    assert header[1:4] == (2, 62, 1) and header[5] == 64
    assert header[8:10] == (64, 56) and header[11:] == (64, 5, 4)
    shoff = header[6]
    sections = [list(struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64)) for i in range(5)]
    assert not any(sections[0]) and len(data) == shoff + 5 * 64
    text, sym, strings, names = sections[1:]
    assert text[1:3] == [1, 6] and text[5] == 12
    assert sym[1:4] == [2, 0, 0] and sym[6:] == [3, 1, 8, 24]
    assert strings[1:4] == names[1:4] == [3, 0, 0]
    assert strings[6:] == names[6:] == [0, 0, 1, 0]
    assert sym[4] == (text[4] + text[5] + 7) & ~7 and sym[5] % 24 == 0
    assert strings[4] == sym[4] + sym[5] and names[4] == strings[4] + strings[5]
    assert shoff == (names[4] + names[5] + 7) & ~7
    assert not any(data[text[4]+text[5]:sym[4]])
    assert not any(data[names[4]+names[5]:shoff])
    shstrings = data[names[4]:names[4]+names[5]]
    assert [shstrings[row[0]:].split(b'\0', 1)[0] for row in sections] == [
        b'', b'.text', b'.symtab', b'.strtab', b'.shstrtab']
    rawstrings = data[strings[4]:strings[4]+strings[5]]
    entries, cursor = {}, 0
    while cursor < len(rawstrings):
        end = rawstrings.index(0, cursor) + 1
        entries[cursor] = rawstrings[cursor:end]
        cursor = end
    wanted = {f'excluded{i}'.encode() for i in range(256)}
    rows, removed, unused = [], set(), set()
    for offset in range(sym[4], sym[4]+sym[5], 24):
        raw = data[offset:offset+24]
        fields = struct.unpack('<IBBHQQ', raw)
        assert fields[0] in entries, 'symbol name is not a complete string entry'
        name = entries[fields[0]][:-1]
        if name in wanted:
            assert fields[1:] == (32, 0, 0, 0, 0), 'unexpected excluded symbol attributes'
            assert name not in removed
            removed.add(name); unused.add(fields[0])
        else:
            rows.append((raw, fields[0]))
    assert removed == (wanted if arm == 'baseline' else set())
    assert {value[:-1] for at, value in entries.items() if at in unused} == removed
    offsets, retained_strings = {}, bytearray()
    for old, value in entries.items():
        if old not in unused:
            offsets[old] = len(retained_strings); retained_strings.extend(value)
    retained_symbols = bytearray()
    for raw, old in rows:
        assert old in offsets, 'retained symbol refers into a removed string'
        retained_symbols.extend(struct.pack('<I', offsets[old]) + raw[4:])
    out = bytearray(data[:sym[4]])
    sym[5] = len(retained_symbols); out.extend(retained_symbols)
    strings[4], strings[5] = len(out), len(retained_strings); out.extend(retained_strings)
    names[4] = len(out); out.extend(shstrings)
    out.extend(bytes((-len(out)) % 8))
    struct.pack_into('<Q', out, 40, len(out))
    for row in sections:
        out.extend(struct.pack('<IIQQQQIIQQ', *row))
    if arm == 'candidate':
        assert out == data, 'candidate metadata must remain byte-for-byte unchanged'
    phend = header[5] + header[9] * header[10]
    return {'sha256': hashlib.sha256(out).hexdigest(), 'removed_weak_undefined': len(removed),
            'removed_symbol_bytes': 24 * len(removed),
            'removed_string_bytes': len(rawstrings) - len(retained_strings),
            'program_headers_sha256': hashlib.sha256(data[header[5]:phend]).hexdigest(),
            'allocated_text_sha256': hashlib.sha256(data[text[4]:text[4]+text[5]]).hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--frontend', choices=['native', 'universal'], required=True)
    p.add_argument('--cpu', type=int, default=27)
    p.add_argument('--samples', type=int, default=15)
    p.add_argument('--oracle-only', action='store_true')
    a = p.parse_args()
    root = a.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {a.cpu})
    env = controlled_environment()
    for name in ['LINK', '_LINK_']:
        env.pop(name, None)
    env.update(BALD_CACHE='off', ZERO_AR_DATE='1')

    def run(command, environment=None, cwd=root, success=True):
        r = subprocess.run(list(map(str, command)), cwd=cwd, env=environment or env,
                           capture_output=True, timeout=120)
        if success:
            assert r.returncode == 0, (command, r.stderr.decode(errors='replace'))
        return r

    def obj(name, source, target='x86_64-linux-gnu'):
        path = root / (name + '.s')
        path.write_text(source + ('\n.section .note.GNU-stack,"",@progbits\n' if 'linux' in target else ''))
        result = path.with_suffix('.o')
        run(['clang', '--target=' + target, '-c', path, '-o', result])
        return result

    entry = '.text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n'
    excluded = obj('excluded', entry + '.section .omit,"e",@progbits\n' + ''.join(
        f'.globl excluded{i}\nexcluded{i}:.quad {i}\n' for i in range(256)))
    stored = obj('stored', entry)
    spaced = obj('input with spaces', entry)
    pe = obj('pe-entry', '.text\n.globl mainCRTStartup\nmainCRTStartup:ret\n', 'x86_64-pc-windows-msvc')
    response = root / 'inputs.rsp'
    response.write_text('"' + spaced.name + '"\n')
    payload = root / 'payload.bin'
    payload.write_bytes(bytes(range(256)) * 16)
    cases = []
    for flavor in ['ld', 'ld.lld']:
        cases += [(flavor + '-excluded-unused', flavor, [excluded], [], {}),
                  (flavor + '-remap', flavor, ['logical.o'],
                   ['--remap-inputs=logical.o=' + stored.name], {})]
    for mode in ['posix', 'windows']:
        cases.append(('rsp-' + mode, 'ld.lld', ['@' + response.name],
                      ['--rsp-quoting=' + mode], {}))
    cases += [('pe-link-environment', 'lld-link', [pe],
               ['/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                '/timestamp:0', '/stack:0x500000'],
               {'LINK': '/stack:0x300000', '_LINK_': '/stack:0x600000'}),
              ('gnu-binary-reproduce', 'ld', [payload.name],
               ['-r', '-m', 'elf_x86_64', '-b', 'binary', '--reproduce=repro.tar'], {})]
    report = {'phase': 'semantic-smoke' if a.oracle_only else 'performance',
              'pairs': 0 if a.oracle_only else a.samples, 'counter': None if a.oracle_only else 'instructions:u',
              'cpu': a.cpu, 'frontend': a.frontend, 'harness_sha256': digest(Path(__file__)),
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'fixtures': {q.name: digest(q) for q in root.iterdir()}, 'manifests': {}, 'rows': []}
    report['harness_dependencies'] = {name: digest(Path(__file__).with_name(name)) for name in
                                      ['bench_env.py', 'correctness_elf_support.py', 'reference_lld.py']}
    drivers = {}
    for arm in ['baseline', 'candidate']:
        manifest = getattr(a, arm + '_manifest').resolve()
        metadata = json.loads(manifest.read_text())
        if not a.oracle_only:
            assert metadata.get('profile') in ('release', 'default release ThinLTO')
            assert metadata.get('default_features') is True and not metadata.get('development_only')
        report['manifests'][arm] = {'path': str(manifest), 'sha256': digest(manifest), 'data': metadata}
        directory = root / arm
        directory.mkdir()
        for flavor in ['ld', 'ld.lld', 'lld-link']:
            name = 'bald' if a.frontend == 'universal' else 'bald-pe' if flavor == 'lld-link' else 'bald-elf'
            binary = getattr(a, arm).resolve() / name
            assert digest(binary) == metadata['binaries'][name]['sha256']
            alias = directory / flavor
            alias.symlink_to(binary)
            drivers[arm, flavor] = alias
    rng = random.Random(12381275)
    for case, flavor, objects, flags, extra_env in cases:
        arm_env = dict(env, **extra_env)
        reference = '/usr/bin/ld' if flavor == 'ld' else reference_lld(flavor)
        output_flag = ['/out:' + str(root / 'reference')] if flavor == 'lld-link' else ['-o', root / 'reference']
        reference_command = [reference, *[f for f in flags if not str(f).startswith('--reproduce=')], *objects, *output_flag]
        run(reference_command, arm_env)

        def facts(path, arm=None):
            if flavor == 'lld-link':
                data = bytearray(path.read_bytes())
                optional = struct.unpack_from('<I', data, 60)[0] + 24
                stack = struct.unpack_from('<Q', data, optional + 72)[0]
                assert stack == (0x600000 if arm == 'baseline' else 0x500000), (arm, stack)
                struct.pack_into('<Q', data, optional + 72, 0)
                return {'stack': stack, 'normalized_sha256': hashlib.sha256(data).hexdigest()}
            image = Elf(path)
            name = '.data' if case == 'gnu-binary-reproduce' else '.text'
            content = image.section_bytes(image.sections[name])
            if case == 'gnu-binary-reproduce':
                assert content == payload.read_bytes()
            else:
                executed = run([path], arm_env, success=False)
                assert executed.returncode == 42, (case, executed.returncode)
            return {'section': name, 'bytes_sha256': hashlib.sha256(content).hexdigest(),
                    'size': len(content)}

        expected = facts(root / 'reference')
        row = {'case': case, 'flavor': flavor, 'reference_facts': expected,
               'reference_command': list(map(str, reference_command)), 'environment': extra_env,
               'samples': {'baseline': [], 'candidate': []}, 'facts': {}, 'output_sha256': {},
               'commands': {}, 'expected_baseline_difference': None}
        if case.endswith('-excluded-unused'):
            excluded_symbols = {name: value for name, value in Elf(root / 'reference').symbols().items()
                                if name.startswith('excluded')}
            expected_symbols = set() if flavor == 'ld' else {f'excluded{i}' for i in range(256)}
            assert set(excluded_symbols) == expected_symbols
            assert all(value == (0, 0, 0, 1, 0, 0) for value in excluded_symbols.values())
            row['reference_excluded_policy'] = {'symbols': len(excluded_symbols),
                'binding': 'omitted' if flavor == 'ld' else 'GLOBAL UND'}
            row['expected_baseline_difference'] = ('baseline emits256 spurious UND WEAK symbols; '
                'candidate omits unused excluded definitions; GNU omits them and LLD retains UND GLOBAL')
        if case == 'rsp-windows':
            rejected = run([drivers['baseline', flavor], '--no-fork', '--threads=1',
                            *flags, *objects, '-o', root / 'baseline-rejected'], arm_env, success=False)
            assert rejected.returncode != 0
            (root / 'baseline-windows-rejection.stderr').write_bytes(rejected.stderr)
            row['expected_baseline_difference'] = 'baseline rejects windows flag; timed baseline uses posix on identical double-quoted tokens'
        if flavor == 'lld-link':
            row['expected_baseline_difference'] = 'baseline _LINK_ overrides CLI:6MiB; candidate and pinned LLD:5MiB'
        for pair in range(1 if a.oracle_only else a.samples):
            order = ['baseline', 'candidate']
            rng.shuffle(order)
            for arm in order:
                selected_flags = ['--rsp-quoting=posix'] if case == 'rsp-windows' and arm == 'baseline' else flags
                output = root / ('image-' + arm)
                final = ['/out:' + str(output)] if flavor == 'lld-link' else ['-o', output]
                command = [drivers[arm, flavor], '--no-fork', '--threads=1', *selected_flags, *objects, *final]
                if pair == 0:
                    run(command, arm_env)
                log = root / f'{case}-{pair}-{arm}.perf'
                if a.oracle_only:
                    result = run(command, arm_env)
                else:
                    result = run(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', log, '--', *command], arm_env)
                    count = int(re.search(r'^(\d+),[^\n]*instructions:u', log.read_text(), re.M)[1])
                    assert count > 0
                    row['samples'][arm].append(count)
                (root / f'{case}-{pair}-{arm}.stderr').write_bytes(result.stderr)
                row['commands'][arm] = list(map(str, command))
                row['output_sha256'][arm] = digest(output)
                if pair == 0:
                    row['facts'][arm] = facts(output, arm)
                    if flavor != 'lld-link':
                        assert row['facts'][arm] == expected
                    if case == 'gnu-binary-reproduce':
                        directory = root / ('replay-' + arm)
                        directory.mkdir()
                        with tarfile.open(root / 'repro.tar') as stream:
                            stream.extractall(directory, filter='data')
                        replay = next(directory.rglob('response.txt'))
                        run([drivers[arm, flavor], '--no-fork', '--threads=1', '@response.txt'],
                            arm_env, cwd=replay.parent)
                        images = [q for q in replay.parent.rglob('*') if q.is_file() and q.read_bytes()[:4] == b'\x7fELF']
                        assert any(Elf(q).section_bytes(Elf(q).sections['.data']) == payload.read_bytes() for q in images if '.data' in Elf(q).sections)
                        row.setdefault('replay', {})[arm] = {'pass': True, 'response_sha256': digest(replay)}
        if flavor == 'lld-link':
            assert row['facts']['baseline']['normalized_sha256'] == row['facts']['candidate']['normalized_sha256']
        elif case.endswith('-excluded-unused'):
            row['excluded_metadata_comparison'] = {
                arm: excluded_comparison(root / ('image-' + arm), arm)
                for arm in ['baseline', 'candidate']}
            compared = row['excluded_metadata_comparison']
            assert compared['baseline']['sha256'] == compared['candidate']['sha256']
            assert compared['baseline']['program_headers_sha256'] == compared['candidate']['program_headers_sha256']
            assert compared['baseline']['allocated_text_sha256'] == compared['candidate']['allocated_text_sha256']
        else:
            assert row['output_sha256']['baseline'] == row['output_sha256']['candidate']
        row['percent_change'] = None if a.oracle_only else (statistics.median(row['samples']['candidate']) / statistics.median(row['samples']['baseline']) - 1) * 100
        row['pass'] = a.oracle_only or row['percent_change'] < 1
        report['rows'].append(row)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(case, row['percent_change'], row['pass'], flush=True)
    report['pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
