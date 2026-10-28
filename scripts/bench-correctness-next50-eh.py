#!/usr/bin/env python3
"""Ordinary x86-64 PC32 EH controls, with independently checked FDE/header PCs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import struct
import subprocess

from bench_env import controlled_environment
from correctness_completion_support import elf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, root, env):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, (command, result.stderr.decode(errors='replace'))
    return result


def symbols(image):
    _, table = image['sections']['.symtab']
    _, strings = image['sections']['.strtab']
    result = {}
    for index, fields in enumerate(struct.iter_unpack('<IBBHQQ', table)):
        name, info, _, section, value, size = fields
        label = strings[name:].split(b'\0', 1)[0].decode()
        result[label] = (index, info, section, value, size)
    return result


def corpus(root, count, env):
    source = root / 'functions.s'
    lines = ['.text', '.globl _start', '_start:call f0',
             'mov %eax,%edi', 'mov $60,%eax', 'syscall']
    for index in range(count):
        lines += [f'.globl f{index}', f'.type f{index},@function',
                  f'f{index}:', '.cfi_startproc']
        if index % 128 == 0:
            lines += ['.cfi_personality 0x1b,eh_personality',
                      '.cfi_lsda 0x1b,eh_lsda']
        lines += ['mov $42,%eax', 'ret', '.cfi_endproc', f'.size f{index},.-f{index}']
    lines += ['.globl eh_personality', '.type eh_personality,@function',
              'eh_personality:ret', '.section .gcc_except_table,"a",@progbits',
              '.globl eh_lsda', 'eh_lsda:.byte 0', '.section .note.GNU-stack,"",@progbits']
    source.write_text('\n'.join(lines) + '\n')
    obj = root / 'functions.o'
    run(['clang', '--target=x86_64-linux-gnu', '-c', source, '-o', obj], root, env)
    image = elf(obj)
    names = symbols(image)
    # Assemblers normally express FDE PCs as a local section symbol plus an
    # offset. Explicitly make a sparse subset refer to global function symbols,
    # preserving S+A, so both scan paths are exercised without synthetic CFI.
    by_value = {names[f'f{i}'][3]: names[f'f{i}'][0] for i in range(0, count, 64)}
    header, rows = image['sections']['.rela.eh_frame']
    _, symtab = image['sections']['.symtab']
    data = bytearray(obj.read_bytes())
    globals_changed = 0
    for index, (offset, info, addend) in enumerate(struct.iter_unpack('<QQq', rows)):
        assert info & 0xffffffff == 2, 'ordinary corpus must contain only PC32'
        symbol = struct.unpack_from('<IBBHQQ', symtab, (info >> 32) * 24)
        if (symbol[1] & 15 == 3 and symbol[3] == names['f0'][2]
                and addend in by_value):
            struct.pack_into('<Qq', data, header[4] + index * 24 + 8,
                             by_value[addend] << 32 | 2, 0)
            globals_changed += 1
    assert globals_changed == (count + 63) // 64
    obj.write_bytes(data)
    return obj, {'fde_count': count, 'global_fde_references': globals_changed,
                 'local_fde_references': count - globals_changed,
                 'global_lsda_references': (count + 127) // 128,
                 'source_sha256': digest(source), 'object_sha256': digest(obj)}


def leb(data, at):
    value, shift = 0, 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, at
        shift += 7
        assert shift < 70


def pointer(data, at, encoding, base):
    assert encoding == 0x1b, hex(encoding)
    return base + at + struct.unpack_from('<i', data, at)[0]


def facts(path, count):
    image = elf(path)
    names = symbols(image)
    eh_header, data = image['sections']['.eh_frame']
    address = eh_header[3]
    cie, fdes, at, metadata_fdes = {}, {}, 0, 0
    while at + 4 <= len(data):
        length = struct.unpack_from('<I', data, at)[0]
        if not length:
            break
        end = at + length + 4
        assert end <= len(data) and length >= 4
        owner = struct.unpack_from('<I', data, at + 4)[0]
        if owner == 0:
            cursor = at + 8
            version = data[cursor]
            cursor += 1
            stop = data.index(0, cursor)
            augmentation = data[cursor:stop]
            cursor = stop + 1
            _, cursor = leb(data, cursor)
            _, cursor = leb(data, cursor)
            if version == 1:
                cursor += 1
            else:
                _, cursor = leb(data, cursor)
            assert augmentation.startswith(b'z')
            _, cursor = leb(data, cursor)
            enc, lsda = 0, None
            for char in augmentation[1:]:
                if char == ord('R'):
                    enc = data[cursor]
                    cursor += 1
                elif char == ord('L'):
                    lsda = data[cursor]
                    cursor += 1
                elif char == ord('P'):
                    personality = data[cursor]
                    cursor += 1
                    assert pointer(data, cursor, personality, address) == names['eh_personality'][3]
                    cursor += 4
                else:
                    raise AssertionError(augmentation)
            assert enc == 0x1b
            cie[at] = (enc, lsda)
        else:
            enc, lsda = cie[at + 4 - owner]
            pc = pointer(data, at + 8, enc, address)
            extent = struct.unpack_from('<I', data, at + 12)[0]
            assert pc not in fdes and extent == 6
            if lsda is not None:
                length, cursor = leb(data, at + 16)
                assert length == 4
                assert pointer(data, cursor, lsda, address) == names['eh_lsda'][3]
                metadata_fdes += 1
            fdes[pc] = address + at
        at = end
    expected = {names[f'f{i}'][3] for i in range(count)}
    assert set(fdes) == expected and metadata_fdes == (count + 127) // 128
    header, table = image['sections']['.eh_frame_hdr']
    assert table[:4] == bytes([1, 0x1b, 3, 0x3b])
    assert pointer(table, 4, 0x1b, header[3]) == address
    n = struct.unpack_from('<I', table, 8)[0]
    assert n == count
    entries = [(header[3] + pc, header[3] + fde)
               for pc, fde in struct.iter_unpack('<ii', table[12:12 + n * 8])]
    assert entries == sorted(fdes.items())
    # PT_GNU_EH_FRAME must expose this exact generated search table.
    assert any(ph[0] == 0x6474e550 and ph[3] == header[3]
               and ph[5] == len(table) for ph in image['programs'])
    child = subprocess.run([str(path)], capture_output=True, timeout=10)
    assert child.returncode == 42
    return {'fdes': len(fdes), 'header_entries': n, 'fde_ranges': 6,
            'verified_personality_lsda_fdes': metadata_fdes, 'runtime_exit': 42}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True, help='Immutable all-five shipping11 directory')
    parser.add_argument('--candidate', type=Path, required=True, help='Immutable all-five candidate directory')
    parser.add_argument('--baseline-manifest', type=Path, required=True)
    parser.add_argument('--candidate-manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=31)
    parser.add_argument('--small', type=int, default=32)
    parser.add_argument('--large', type=int, default=8192)
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not (root / 'report.json').exists(), 'preserve prior measurements in a separate directory'
    env = controlled_environment()
    env.update(BALD_CACHE='off', DEBUGINFOD_URLS='')
    manifests = {arm: json.loads(path.read_text()) for arm, path in
                 [('baseline', args.baseline_manifest), ('candidate', args.candidate_manifest)]}
    report = {'counter': 'instructions:u', 'matched_pairs': args.samples, 'cpu': args.cpu,
              'gate': 'Every cell strictly <1% ratio-of-median instruction increase',
              'environment': {'BALD_CACHE': 'off', 'workers': 1, 'filesystem': 'warm'},
              'harness_sha256': digest(Path(__file__)), 'artifacts': {}, 'corpora': {}, 'rows': []}
    binaries = {}
    for arm, folder in [('baseline', args.baseline), ('candidate', args.candidate)]:
        report['artifacts'][arm] = {'source_commit': manifests[arm]['source_commit'], 'binaries': {}}
        for binary in ['bald', 'bald-elf']:
            path = (folder / binary).resolve()
            sha = digest(path)
            assert sha == manifests[arm]['binaries'][binary]['sha256']
            binaries[(arm, binary)] = path
            report['artifacts'][arm]['binaries'][binary] = {'path': str(path), 'sha256': sha}
    for size, count in [('small', args.small), ('large', args.large)]:
        case_root = root / size
        case_root.mkdir(exist_ok=True)
        obj, description = corpus(case_root, count, env)
        report['corpora'][size] = description
        for binary in ['bald-elf', 'bald']:
            for flavor in ['ld', 'ld.lld']:
                row = {'corpus': size, 'frontend': binary, 'flavor': flavor,
                       'samples': {'baseline': [], 'candidate': []}, 'facts': {},
                       'commands': {}, 'output_sha256': {}}
                commands = {}
                for arm in ['baseline', 'candidate']:
                    folder = case_root / (binary + '-' + ('base' if arm == 'baseline' else 'cand'))
                    folder.mkdir(exist_ok=True)
                    alias = folder / flavor
                    alias.unlink(missing_ok=True)
                    alias.symlink_to(binaries[(arm, binary)])
                    commands[arm] = [alias, '--no-fork', '--threads=1', '--eh-frame-hdr',
                                     '--build-id=none', '-e', '_start', obj, '-o', folder / ('image-' + flavor)]
                    run(commands[arm], case_root, env)
                    row['facts'][arm] = facts(commands[arm][-1], count)
                    row['output_sha256'][arm] = digest(commands[arm][-1])
                    row['commands'][arm] = list(map(str, commands[arm]))
                assert row['facts']['baseline'] == row['facts']['candidate']
                for pair in range(args.samples):
                    for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                        label = f'{size}-{binary}-{flavor}-{pair}-{arm}'
                        log = root / (label + '.perf')
                        result = run(['perf', 'stat', '--no-big-num', '-x', ';', '-e',
                                      'instructions:u', '-o', log, '--', *commands[arm]], case_root, env)
                        (root / (label + '.stderr')).write_bytes(result.stderr)
                        match = re.search(r'^(\d+);[^\n]*instructions:u', log.read_text(), re.M)
                        assert match, log.read_text()
                        row['samples'][arm].append(int(match[1]))
                        assert facts(commands[arm][-1], count) == row['facts'][arm]
                        assert digest(commands[arm][-1]) == row['output_sha256'][arm]
                row['percent_change'] = 100 * (statistics.median(row['samples']['candidate']) /
                                               statistics.median(row['samples']['baseline']) - 1)
                row['pass'] = row['percent_change'] < 1
                report['rows'].append(row)
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(size, binary, flavor, f"{row['percent_change']:+.6f}%", flush=True)
    report['all_pass'] = all(row['pass'] for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
