#!/usr/bin/env python3
"""Replay the predeclared 25-shape LLD TLS merge compatibility diagnostic."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tls_layout(path):
    image = path.read_bytes()
    assert image[:6] == b'\x7fELF\x02\x01'
    phoff = struct.unpack_from('<Q', image, 32)[0]
    phnum = struct.unpack_from('<H', image, 56)[0]
    headers = [struct.unpack_from('<IIQQQQQQ', image, phoff + index * 56) for index in range(phnum)]
    tls, = [header for header in headers if header[0] == 7]
    shoff = struct.unpack_from('<Q', image, 40)[0]
    shnum, names_index = struct.unpack_from('<HH', image, 60)
    sections = [struct.unpack_from('<IIQQQQIIQQ', image, shoff + index * 64) for index in range(shnum)]
    names = sections[names_index]
    strings = image[names[4]:names[4] + names[5]]
    data, = [section for section in sections if strings[section[0]:].split(b'\0', 1)[0] == b'.tdata']
    return dict(vaddr=tls[3], p_align=tls[7], aligned=tls[3] % tls[7] == 0,
                filesz=tls[5], memsz=tls[6], tdata_sh_addralign=data[8])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('candidate', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    records = Path(__file__).resolve().parent
    before = json.loads((records / 'tls-layout-merge-reference.json').read_text())
    reference = Path(before['reference_binary'])
    assert digest(reference) == before['reference_sha256']
    candidate = args.candidate.resolve()
    candidate_hash = digest(candidate)
    args.output.mkdir(exist_ok=False)
    output = args.output.resolve()
    linker = output / 'ld.lld'
    linker.symlink_to(candidate)
    rows = []
    shapes = [('normal', []), ('nmagic', ['-n']), ('omagic', ['-N']),
              ('noseparate', ['-z', 'noseparate-code']), ('separate', ['-z', 'separate-code'])]
    for pad in [0, 1, 7, 23, 63]:
        source = output / f'input-{pad}.s'
        obj = source.with_suffix('.o')
        source.write_text(f'.text\n.global _start\n_start: mov $60,%eax;mov $42,%edi;syscall\n'
                          f'.section .rodata\n.zero {pad + 1}\n.data\n.quad 1\n'
                          '.section .tdata,"awT",@progbits\n.balign 8\n.quad 5\n'
                          '.section .tbss,"awT",@nobits\n.balign 64\n.zero 16\n')
        subprocess.run(['/usr/bin/as', str(source), '-o', str(obj)], check=True, capture_output=True)
        for shape, flags in shapes:
            row = dict(pad=pad, shape=shape, source_sha256=digest(source), object_sha256=digest(obj))
            for arm, executable in [('candidate', linker), ('lld23', reference)]:
                image = output / f'{arm}-{shape}-{pad}'
                command = [str(executable), '-static', '-e', '_start', *flags, str(obj), '-o', str(image)]
                result = subprocess.run(command, capture_output=True, text=True)
                assert result.returncode == 0, (command, result.stderr)
                row[arm] = dict(command=command, image_sha256=digest(image), **tls_layout(image))
            ref = row['lld23']
            current = row['candidate']
            expected = next(case['lld23'] for case in before['cases']
                            if case['pad'] == pad and case['shape'] == shape)
            assert ref['aligned'] == expected['aligned'], row
            assert current['aligned'] == ref['aligned'], row
            assert current['p_align'] == ref['p_align'] == 64, row
            assert current['tdata_sh_addralign'] == ref['tdata_sh_addralign'] == 8, row
            assert current['filesz'] == ref['filesz'] == 8, row
            row['passed'] = True
            rows.append(row)
    assert digest(candidate) == candidate_hash and digest(reference) == before['reference_sha256']
    receipt = dict(candidate=str(candidate), candidate_sha256=candidate_hash,
                   reference_sha256=before['reference_sha256'], binary_guards=True,
                   cases=rows, passed=len(rows), total=25)
    (output / 'results.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(dict(passed=len(rows), total=25, candidate_sha256=candidate_hash)))


if __name__ == '__main__':
    main()
