#!/usr/bin/env python3
"""Compare actual archive selection and executable results in both personalities."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    candidate_hash = digest(candidate)
    before = json.loads((Path(__file__).resolve().parent / 'sysroot-prefix-reference.json').read_text())
    gnu = Path('/usr/bin/ld')
    lld, = [Path(path) for path in before['reference_sha256'] if path != str(gnu)]
    for reference in [gnu, lld]:
        assert digest(reference) == before['reference_sha256'][str(reference)]
    args.output.mkdir(exist_ok=False)
    output = args.output.resolve()
    root = output / 'sr'
    for directory, value in [(output / 'srdir', 11), (root / 'dir', 22)]:
        directory.mkdir(parents=True)
        source = directory / 'pick.s'
        source.write_text(f'.text\n.globl picked\n.type picked,@function\npicked: mov ${value},%eax;ret\n')
        obj = directory / 'pick.o'
        subprocess.run(['/usr/bin/as', str(source), '-o', str(obj)], check=True, capture_output=True)
        subprocess.run(['/usr/bin/ar', 'rcs', str(directory / 'libopen53pick.a'), str(obj)],
                       check=True, capture_output=True)
    main_source = output / 'main.s'
    main_source.write_text('.text\n.globl _start\n_start: call picked;mov %eax,%edi;mov $60,%eax;syscall\n')
    obj = output / 'main.o'
    subprocess.run(['/usr/bin/as', str(main_source), '-o', str(obj)], check=True, capture_output=True)
    rows = []
    for mode, reference in [('ld', gnu), ('ld.lld', lld)]:
        linker = output / mode
        linker.symlink_to(candidate)
        for trailing in [False, True]:
            for marker in ['=dir', '=/dir']:
                row = dict(mode=mode, trailing_root_slash=trailing, marker=marker)
                for arm, executable in [('candidate', linker), ('reference', reference)]:
                    image = output / f'{mode}-{len(rows)}-{arm}'
                    command = [str(executable), '--sysroot=' + str(root) + ('/' if trailing else ''),
                               '-L' + marker, '-static', '-e', '_start', str(obj), '-lopen53pick',
                               '-o', str(image), '--trace']
                    result = subprocess.run(command, env=dict(os.environ, BALD_CACHE='0'),
                                            capture_output=True, text=True)
                    assert result.returncode == 0, (command, result.stderr)
                    runtime = subprocess.run([str(image)], capture_output=True, timeout=10)
                    row[arm] = dict(command=command, link_returncode=result.returncode, trace=result.stdout,
                                    image_sha256=digest(image), runtime_returncode=runtime.returncode)
                expected = 11 if mode == 'ld' and not trailing and marker == '=dir' else 22
                assert row['reference']['runtime_returncode'] == expected, row
                assert row['candidate']['runtime_returncode'] == expected, row
                row['passed'] = True
                rows.append(row)
    assert digest(candidate) == candidate_hash
    for reference in [gnu, lld]:
        assert digest(reference) == before['reference_sha256'][str(reference)]
    inputs = {str(path.relative_to(output)): digest(path) for path in output.rglob('*')
              if path.is_file() and path.suffix in ['.s', '.o', '.a']}
    receipt = dict(candidate=str(candidate), candidate_sha256=candidate_hash, binary_guards=True,
                   reference_sha256=before['reference_sha256'], inputs_sha256=inputs,
                   cases=rows, passed=len(rows), total=8)
    (output / 'results.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(passed=len(rows), total=8, candidate_sha256=candidate_hash)))


if __name__ == '__main__':
    main()
