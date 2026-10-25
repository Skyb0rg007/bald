#!/usr/bin/env python3
"""Full CLI discovery of raw INPUT/INCLUDE paths and ignored comment bytes.

Pass a source-built bald-elf and a fresh output directory. Linux x86-64 only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from reference_lld import reference_lld


def run(command):
    p = subprocess.run(list(map(os.fspath, command)), capture_output=True,
                       timeout=60, env=dict(os.environ, BALD_CACHE='off', LC_ALL='C'))
    return {'argv_hex': [os.fsencode(x).hex() for x in command],
            'status': p.returncode, 'stdout_hex': p.stdout.hex(),
            'stderr_hex': p.stderr.hex()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('binary', type=Path)
    ap.add_argument('output', type=Path)
    args = ap.parse_args()
    binary, root = args.binary.resolve(), args.output.resolve()
    root.mkdir(parents=True)
    for flavor in ['bald', 'ld.lld']:
        (root/flavor).symlink_to(binary)
    source = root/'entry.s'
    source.write_bytes(b'.text\n.globl _start\n_start: mov $60,%eax\nmov $11,%edi\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    obj = root/'entry.o'
    assert run(['clang', '-c', source, '-o', obj])['status'] == 0
    body = b'SECTIONS { . = 0x400000; .text : { *(.text) } }\nENTRY(_start)\n'
    variants = [(route, raw.hex(), raw, True)
                for route in ['input', 'include-path', 'comment', 'include-comment']
                for raw in [b'\xff', b'\xc3']]
    variants += [(route, label, raw, False)
                 for route in ['input', 'include-path']
                 for label, raw in [('ascii', b'a'), ('unicode', 'é'.encode())]]
    variants += [(route, 'unicode', 'é'.encode(), False)
                 for route in ['comment', 'include-comment']]
    records = []
    for route, label, raw, mismatch in variants:
        case = root/(route+'-'+label)
        case.mkdir()
        script = body+b'INPUT("'+os.fsencode(obj)+b'")\n'
        if route == 'input':
            path = os.fsencode(case)+b'/member-'+raw+b'.o'
            with open(path, 'wb') as stream:
                stream.write(obj.read_bytes())
            script = body+b'INPUT("'+path+b'")\n'
        elif route == 'include-path':
            path = os.fsencode(case)+b'/part-'+raw+b'.ld'
            with open(path, 'wb') as stream:
                stream.write(script)
            script = b'INCLUDE "'+path+b'"\n'
        elif route == 'comment':
            script = b'/* '+raw+b' */\n'+script
        elif route == 'include-comment':
            path = case/'part.ld'
            path.write_bytes(b'/* '+raw+b' */\n'+script)
            script = b'INCLUDE "'+os.fsencode(path)+b'"\n'
        (case/'main.ld').write_bytes(script)
        for flavor, reference in [('bald', 'ld'), ('ld.lld', reference_lld('ld.lld'))]:
            pair = {'case': case.name, 'flavor': flavor, 'expected_mismatch': mismatch,
                    'script_hex': script.hex()}
            for who, tool in [('candidate', root/flavor), ('reference', reference)]:
                output = case/(flavor+'-'+who)
                command = [tool]
                if who == 'candidate':
                    command += ['--no-fork', '--threads=1']
                result = run(command+['-T', case/'main.ld', '-o', output])
                result['output_exists'] = output.exists()
                if result['status'] == 0:
                    result['native_exit'] = run([output])['status']
                    assert result['native_exit'] == 11, result
                    result['elf_sha256'] = hashlib.sha256(output.read_bytes()).hexdigest()
                pair[who] = result
            assert pair['reference']['status'] == 0, pair
            if mismatch:
                assert pair['candidate']['status'] != 0, pair
                assert not pair['candidate']['output_exists'], pair
                assert b'utf-8' in bytes.fromhex(pair['candidate']['stderr_hex']).lower(), pair
            else:
                assert pair['candidate']['status'] == 0, pair
            records.append(pair)
    report = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD']).decode().strip(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'versions': {tool: run([tool, '--version']) for tool in ['clang', 'ld', reference_lld('ld.lld')]},
              'mismatches': sum(r['expected_mismatch'] for r in records),
              'controls': sum(not r['expected_mismatch'] for r in records), 'records': records}
    (root/'results.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f"{report['mismatches']} mismatches, {report['controls']} controls")


if __name__ == '__main__':
    main()
