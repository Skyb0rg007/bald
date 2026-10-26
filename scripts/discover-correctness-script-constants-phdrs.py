#!/usr/bin/env python3
"""Full CLI comparisons for page-dependent fills and GNU PHDRS type expressions."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


def run(command, cwd):
    p = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=120)
    return {"command": list(map(str, command)), "status": p.returncode,
            "stdout": p.stdout.decode(errors="replace"), "stderr": p.stderr.decode(errors="replace")}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode(path):
    b = path.read_bytes()
    wide = b[4] == 2
    assert b[:4] == b'\x7fELF' and b[5] == 1
    if wide:
        po, so = struct.unpack_from('<QQ', b, 32)
        pe, pn, se, sn, names = struct.unpack_from('<HHHHH', b, 54)
        sections = [struct.unpack_from('<IIQQQQIIQQ', b, so + i * se) for i in range(sn)]
    else:
        po, so = struct.unpack_from('<II', b, 28)
        pe, pn, se, sn, names = struct.unpack_from('<HHHHH', b, 42)
        sections = [struct.unpack_from('<IIIIIIIIII', b, so + i * se) for i in range(sn)]
    h = sections[names]
    strings = b[h[4]:h[4] + h[5]]
    result = {}
    for h in sections:
        name = strings[h[0]:].split(b'\0', 1)[0].decode()
        if name == '.probe':
            result['probe'] = {"type": h[1], "address": h[3], "size": h[5],
                               "bytes": b[h[4]:h[4] + h[5]].hex()}
    result['segment_types'] = [struct.unpack_from('<I', b, po + i * pe)[0] for i in range(pn)]
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--source-commit', required=True)
    p.add_argument('--family', choices=['fill', 'phdr'], required=True)
    a = p.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    bald = a.bald.resolve()
    driver = out / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(bald)
    results = {"source_commit": a.source_commit, "bald": str(bald), "bald_sha256": sha(bald),
               "reference_version": run(['ld', '--version'], out), "cases": []}
    cases = []
    if a.family == 'fill':
        for constant, option in [('MAXPAGESIZE', 'max-page-size'), ('COMMONPAGESIZE', 'common-page-size')]:
            for value in [0x1000, 0x2000, 0x10000]:
                for route in ['body', 'trailer', 'type']:
                    for literal in [False, True]:
                        expr = str(value) if literal else f'CONSTANT({constant})'
                        if route == 'body':
                            probe = f'.probe : {{ BYTE(1) FILL({expr}) . += 8; BYTE(2) }}'
                        elif route == 'trailer':
                            probe = f'.probe : {{ BYTE(1) . += 8; BYTE(2) }} = {expr}'
                        else:
                            probe = f'.probe (TYPE = {expr}) : {{ BYTE(1) }}'
                        cases.append((f'{constant}-{value:x}-{route}-{literal}', probe,
                                      ['-z', f'{option}=0x{value:x}'], value != 0x1000 and not literal))
    else:
        for expression in ['PT_LOAD', '1', '0x1', '01', '(1)', '1+0', '(1 + 0)',
                           '(1 << 0)', '(3 & 1)', '(0 ? 2 : 1)', '010', '0x8']:
            for position in ['before', 'after']:
                phdr = f'PHDRS {{ text {expression} FLAGS(5); }}'
                sections = 'SECTIONS { . = 0x400000; .text : { *(.text) } :text }'
                script = phdr + sections if position == 'before' else sections + phdr
                cases.append((f'{expression}-{position}', script, [], expression not in ['PT_LOAD', '1', '0x1', '01', '0x8']))
    for bits in [64, 32]:
        source = out / f'entry{bits}.s'
        code = 'mov $60,%eax; mov $7,%edi; syscall' if bits == 64 else 'mov $1,%eax; mov $7,%ebx; int $0x80'
        source.write_text(f'.global _start\n.text\n_start: {code}\n')
        obj = out / f'entry{bits}.o'
        compiled = run(['clang', '-target', 'x86_64-linux-gnu' if bits == 64 else 'i386-linux-gnu', '-c', source, '-o', obj], out)
        assert compiled['status'] == 0, compiled
        results.setdefault('compilations', []).append(compiled)
        for index, (name, body, options, expected) in enumerate(cases):
            script = out / f'case-{bits}-{index}.ld'
            script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } ' + body + ' }' if a.family == 'fill' else body)
            case = {"name": name, "bits": bits, "script": script.read_text(), "script_sha256": sha(script),
                    "expected_mismatch": expected, "links": {}}
            for label, linker in [('reference', 'ld'), ('candidate', driver)]:
                image = out / f'case-{bits}-{index}-{label}'
                image.unlink(missing_ok=True)
                command = [linker, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', *options, '-T', script, obj, '-o', image]
                link = run(command, out)
                link['published'] = image.exists()
                if link['status'] == 0:
                    link['elf'] = decode(image)
                    link['sha256'] = sha(image)
                    if bits == 64 and (a.family == 'fill' or link['elf']['segment_types'] == [1]):
                        link['execution'] = run([image], out)
                        assert link['execution']['status'] == 7, link
                case['links'][label] = link
            ref, cand = case['links']['reference'], case['links']['candidate']
            assert ref['status'] == 0, case
            # Default segment inventories differ by frontend policy (GNU_STACK).
            # Fill cases compare the actual section bytes/type/extent only.
            key = 'probe' if a.family == 'fill' else 'segment_types'
            case['mismatch'] = (ref['status'] != cand['status'] or
                                ref.get('elf', {}).get(key) != cand.get('elf', {}).get(key))
            results['cases'].append(case)
    results['summary'] = {"pairs": len(results['cases']), "mismatches": sum(c['mismatch'] for c in results['cases']),
                          "controls": sum(not c['mismatch'] for c in results['cases'])}
    (out / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results['summary']))
    unexpected = [c['name'] for c in results['cases'] if c['mismatch'] != c['expected_mismatch']]
    assert not unexpected, unexpected


if __name__ == '__main__':
    main()
