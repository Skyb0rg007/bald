#!/usr/bin/env python3
"""Record full-link STARTUP and symbol-directive byte identities."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def run(argv, cwd):
    p = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True,
                       timeout=60, env=dict(os.environ, BALD_CACHE='0'))
    return dict(argv=list(map(str, argv)), status=p.returncode,
                stderr=p.stderr.decode(errors='backslashreplace'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def symbols(path):
    b = path.read_bytes()
    offset = struct.unpack_from('<Q', b, 40)[0]
    stride, count = struct.unpack_from('<HH', b, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', b, offset+i*stride)
               for i in range(count)]
    names = []
    for h in headers:
        if h[1] != 2:
            continue
        st = headers[h[6]]
        strings = b[st[4]:st[4]+st[5]]
        for pos in range(h[4], h[4]+h[5], h[9]):
            n, = struct.unpack_from('<I', b, pos)
            names.append(strings[n:].split(b'\0', 1)[0].hex())
    return names


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('family', choices=['startup', 'symbols'])
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--report', type=Path, required=True)
    args = p.parse_args()
    bald, lld = args.bald.resolve(), args.lld.resolve()
    gnu = Path(shutil.which('ld')).resolve()
    report = dict(source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  family=args.family, binaries={str(t): sha(t) for t in (bald, lld, gnu)},
                  versions={str(t): run([t, *(['-flavor', 'gnu'] if t == lld else []), '--version'], Path.cwd()) for t in (gnu, lld)}, cases=[])
    with tempfile.TemporaryDirectory(prefix='bald-directive-bytes-') as tmp:
        root = Path(tmp)
        layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } }\n'
        code = b'mov $60,%eax; mov $7,%edi; syscall\n'
        for name in (b'plain', 'café'.encode(), b'raw\xff', b'raw\xc3', 'raw\ufffd'.encode()):
            for directive in (['STARTUP'] if args.family == 'startup' else ['ENTRY', 'EXTERN']):
                if directive == 'STARTUP':
                    # A lossy substitution must execute 11 instead of 7.
                    (root/'decoy.s').write_bytes(b'.text\n.globl _start\n_start: '+code.replace(b'$7', b'$11'))
                    decoy = root/'raw\ufffd.o'
                    assert run(['as', 'decoy.s', '-o', decoy], root)['status'] == 0
                    asm = b'.text\n.globl _start\n_start: ' + code
                    (root/'main.s').write_bytes(b'.text\n.weak _start\n_start: '+code.replace(b'$7', b'$11'))
                    assert run(['as', 'main.s', '-o', 'main.o'], root)['status'] == 0
                    inputs = ['main.o']
                    data = b'STARTUP("' + name + b'.o")\n' + layout
                    obj = root / os.fsdecode(name+b'.o')
                else:
                    # Assemble the exact quoted byte name; no object rewriting.
                    asm = b'.text\n.globl "' + name + b'"\n"' + name + b'": ' + code
                    if directive == 'ENTRY':
                        asm = b'.text\n.globl _start\n_start: '+code.replace(b'$7', b'$11')+asm
                    obj = root/'named.o'
                    data = directive.encode()+b'("'+name+b'")\n'+layout
                    inputs = ['named.o']
                    if directive == 'EXTERN':
                        inputs = ['main.o', 'libnamed.a']
                (root/'input.s').write_bytes(asm)
                compiled = run(['as', 'input.s', '-o', obj], root)
                assert compiled['status'] == 0, compiled
                if directive == 'EXTERN':
                    (root/'main.s').write_bytes(b'.text\n.globl _start\n_start: '+code)
                    assert run(['as', 'main.s', '-o', 'main.o'], root)['status'] == 0
                    (root/'libnamed.a').unlink(missing_ok=True)
                    assert run(['ar', 'rcs', 'libnamed.a', 'named.o'], root)['status'] == 0
                flavors = [('gnu', gnu)] if directive == 'STARTUP' else [('gnu', gnu), ('lld', lld)]
                for flavor, ref in flavors:
                    for explicit in (False, True):
                        script = data if explicit else b'INPUT('+b' '.join(i.encode() for i in inputs)+b')\n'+data
                        if not inputs and not explicit:
                            script = data
                        (root/'case.ld').write_bytes(script)
                        row = dict(name_hex=name.hex(), directive=directive, flavor=flavor,
                                   explicit=explicit, script_hex=script.hex(), assembly_hex=asm.hex())
                        for who, tool in [('reference', ref), ('bald', bald)]:
                            out = root/'out'
                            out.unlink(missing_ok=True)
                            cmd = [tool]
                            if flavor == 'lld':
                                cmd += ['-flavor', 'gnu']
                            if who == 'bald':
                                cmd += ['--no-fork']
                            cmd += (['-T', 'case.ld']+inputs if explicit else ['case.ld'])+['-o', 'out']
                            record = run(cmd, root)
                            record['output_exists'] = out.exists()
                            if record['status'] == 0:
                                try:
                                    record['native_exit'] = run([out], root)['status']
                                except OSError as error:
                                    record['native_error'] = str(error)
                                record['entry'] = struct.unpack_from('<Q', out.read_bytes(), 24)[0]
                                record['named_symbol_present'] = name.hex() in symbols(out)
                                record['sha256'] = sha(out)
                                if directive != 'STARTUP':
                                    assert record['native_exit'] == 7, record
                                if directive != 'STARTUP':
                                    assert record['named_symbol_present'], record
                            row[who] = record
                        row['mismatch'] = ((row['reference']['status'] == 0) != (row['bald']['status'] == 0)
                                           or row['reference'].get('native_exit') != row['bald'].get('native_exit'))
                        report['cases'].append(row)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(cases=len(report['cases']), mismatches=sum(r['mismatch'] for r in report['cases']))))


if __name__ == '__main__':
    main()
