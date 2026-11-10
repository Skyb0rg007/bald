#!/usr/bin/env python3
"""Check LLD's last-code LOAD padding against the pinned actual reference."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sections(path):
    image = path.read_bytes()
    shoff = struct.unpack_from('<Q', image, 40)[0]
    count, names_index = struct.unpack_from('<HH', image, 60)
    headers = [struct.unpack_from('<IIQQQQIIQQ', image, shoff + index * 64) for index in range(count)]
    names = headers[names_index]
    strings = image[names[4]:names[4] + names[5]]
    return {strings[header[0]:].split(b'\0', 1)[0].decode(): dict(address=header[3], offset=header[4],
            size=header[5], align=header[8], flags=header[2]) for header in headers}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    records = Path(__file__).resolve().parent
    reference_receipt = json.loads((records / 'tls-layout-merge-reference.json').read_text())
    reference = Path(reference_receipt['reference_binary'])
    assert digest(reference) == reference_receipt['reference_sha256']
    candidate = args.candidate.resolve()
    candidate_hash = digest(candidate)
    args.output.mkdir(exist_ok=False)
    output = args.output.resolve()
    linker = output / 'ld.lld'
    linker.symlink_to(candidate)
    rows = []
    flags = [('default', []), ('code', ['-z', 'separate-code']),
             ('loadable', ['-z', 'separate-loadable-segments'])]
    script = output / 'script.ld'
    script.write_text('SECTIONS { . = 0x10000; .text1 : { *(.text1) } .ro1 : { *(.ro1) } '
                      '.text2 : { *(.text2) } .ro2 : { *(.ro2) } .data : { *(.data) } }\n')
    for code_size in [1, 33, 4097]:
        for ro_size in [1, 31]:
            for second_code in [False, True]:
                source = output / f'input-{code_size}-{ro_size}-{int(second_code)}.s'
                obj = source.with_suffix('.o')
                source.write_text(f'.section .text1,"ax"\n.fill {code_size},1,0x90\n'
                                  f'.section .ro1,"a"\n.fill {ro_size},1,0x31\n'
                                  + ('.section .text2,"ax"\n.byte 0x90\n' if second_code else '')
                                  + '.section .ro2,"a"\n.quad 2\n.data\n.quad 3\n')
                subprocess.run(['/usr/bin/as', str(source), '-o', str(obj)], check=True, capture_output=True)
                for shape, options in flags:
                    tag = f'{code_size}-{ro_size}-{int(second_code)}-{shape}'
                    row = dict(code_size=code_size, ro_size=ro_size, second_code=second_code, shape=shape,
                               source_sha256=digest(source), object_sha256=digest(obj))
                    for arm, executable in [('candidate', linker), ('lld23', reference)]:
                        image = output / (arm + '-' + tag)
                        command = [str(executable), '-T', str(script), str(obj), *options, '-o', str(image)]
                        result = subprocess.run(command, capture_output=True, text=True)
                        assert result.returncode == 0, (command, result.stderr)
                        selected = sections(image)
                        names = ['.text1', '.ro1', '.ro2', '.data'] + (['.text2'] if second_code else [])
                        row[arm] = dict(command=command, image_sha256=digest(image),
                                        sections={name: selected[name] for name in names})
                    assert row['candidate']['sections'] == row['lld23']['sections'], row
                    row['passed'] = True
                    rows.append(row)
    assert digest(candidate) == candidate_hash and digest(reference) == reference_receipt['reference_sha256']
    receipt = dict(candidate=str(candidate), candidate_sha256=candidate_hash,
                   reference_sha256=reference_receipt['reference_sha256'], binary_guards=True,
                   script_sha256=digest(script), cases=rows, passed=len(rows), total=36)
    (output / 'results.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(passed=len(rows), total=36, candidate_sha256=candidate_hash)))


if __name__ == '__main__':
    main()
