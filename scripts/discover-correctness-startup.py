#!/usr/bin/env python3
"""Compare GNU STARTUP duplicate validation and native filename handling."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def run(command, **kwargs):
    return subprocess.run(list(map(os.fspath, command)), capture_output=True, timeout=60, **kwargs)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = args.bald.resolve()
    candidate = out / 'ld'
    candidate.unlink(missing_ok=True)
    candidate.symlink_to(bald)
    asm = out / 'entry.s'
    asm.write_text('.global _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
    obj = out / 'entry.o'
    compilation = ['clang', '-c', asm, '-o', obj]
    assert run(compilation).returncode == 0
    # A second nonconflicting object makes ignoring a duplicate visible in symbols.
    data_asm = out / 'extra.s'
    data_asm.write_text('.global extra\n.data\nextra: .long 123\n')
    data_obj = out / 'extra.o'
    assert run(['clang', '-c', data_asm, '-o', data_obj]).returncode == 0
    marker_asm = out / 'marker.s'
    marker_asm.write_text('.section .note.GNU-stack,"",@progbits\n')
    marker = out / 'marker.o'
    assert run(['clang', '-c', marker_asm, '-o', marker]).returncode == 0
    cases = []
    for route in ['explicit']:
        for name, raw in [('ascii', b'start.o'), ('unicode', 'start-é.o'.encode()),
                          ('raw-ff', b'start-\xff.o'), ('raw-c3', b'start-\xc3.o'),
                          ('raw-leading-ff', b'\xff-start.o'), ('raw-leading-c3', b'\xc3-start.o')]:
            for quoted in [False, True]:
                if name != 'ascii' and not quoted:
                    continue
                cases.append((f'path-{route}-{name}-{quoted}', route, 'paths',
                              name.startswith('raw'), raw, quoted, 'single'))
        for kind in ['same', 'different', 'include', 'separate']:
            cases.append((f'duplicate-{route}-{kind}', route, 'duplicates',
                          True, b'start.o', False, kind))
        for kind in ['single', 'input', 'include-single']:
            cases.append((f'control-{route}-{kind}', route, 'duplicates',
                          False, b'start.o', False, kind))
    records = []
    layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } }\n'
    for name, route, family, expected, raw, quoted, kind in cases:
        case = out / name
        case.mkdir(exist_ok=True)
        target = os.fsencode(case) + b'/' + raw
        shutil.copyfile(obj, target)
        shutil.copyfile(data_obj, case / 'extra.o')
        token = b'"' + raw + b'"' if quoted else raw
        text = b'STARTUP(' + token + b')\n'
        if kind == 'same':
            text += b'STARTUP(start.o)\n'
        elif kind == 'different':
            text += b'STARTUP(extra.o)\n'
        elif kind in ['include', 'include-single']:
            (case / 'inc.ld').write_bytes(b'STARTUP(extra.o)\n' if kind == 'include' else b'/* empty */\n')
            text += b'INCLUDE inc.ld\n'
        elif kind == 'separate':
            (case / 'second.ld').write_bytes(b'STARTUP(extra.o)\n')
        elif kind == 'input':
            text += b'INPUT(extra.o)\n'
        script = case / 'layout.ld'
        script.write_bytes(text + layout)
        results = {}
        for label, linker in [('reference', Path('/usr/bin/ld')), ('candidate', candidate)]:
            image = case / label
            image.unlink(missing_ok=True)
            command = [linker]
            command += ['-T', 'layout.ld'] if route == 'explicit' else ['layout.ld']
            if kind == 'separate':
                command += ['-T', 'second.ld'] if route == 'explicit' else ['second.ld']
            command += [marker, '-o', image]
            result = run(command, cwd=case)
            record = {'command': list(map(str, command)), 'cwd': str(case),
                      'returncode': result.returncode,
                      'stderr': result.stderr.decode(errors='backslashreplace'),
                      'published': image.exists()}
            if result.returncode == 0:
                record['sha256'] = sha(image)
                record['exit'] = run([image]).returncode
                assert record['exit'] == 7, record
                symbols = run(['nm', image]).stdout.decode()
                record['extra_defined'] = any(line.endswith(' extra') for line in symbols.splitlines())
            else:
                assert not image.exists(), record
            results[label] = record
        differs = (results['reference']['returncode'] == 0) != (results['candidate']['returncode'] == 0)
        assert differs == expected, (name, results)
        if family == 'duplicates' and expected:
            assert 'multiple STARTUP files' in results['reference']['stderr']
            assert not results['candidate']['extra_defined']
        records.append({'name': name, 'family': family, 'mismatch': differs,
                        'script_hex': script.read_bytes().hex(), 'results': results})
    metadata = {'source_commit': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'candidate': str(bald), 'candidate_sha256': sha(bald),
                'reference_sha256': sha(Path('/usr/bin/ld')),
                'reference_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
                'reproducer_sha256': sha(Path(__file__)), 'compile_command': list(map(str, compilation)),
                'cases': records}
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    for family in ['paths', 'duplicates']:
        selected = [c for c in records if c['family'] == family]
        print(f'{family}: {sum(c["mismatch"] for c in selected)} mismatches, '
              f'{sum(not c["mismatch"] for c in selected)} controls')


if __name__ == '__main__':
    main()
