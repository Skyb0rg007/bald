#!/usr/bin/env python3
"""Check native positional argv transport, literal decoys and retained edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def invoke(argv, cwd, cache='off', success=True):
    argv = [os.fsencode(a) for a in argv]
    p = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=40,
                       env=dict(os.environ, BALD_CACHE=cache))
    record = dict(argv_hex=[a.hex() for a in argv], status=p.returncode, stderr_hex=p.stderr.hex())
    assert (p.returncode == 0) == success, record
    return record


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    bald = args.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-native-argv-') as tmp:
        work = Path(tmp)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(bald)
        def compile(name, code):
            (work / 'entry.s').write_text(f'.globl _start\n.text\n_start: mov $60,%eax; mov ${code},%edi; syscall\n')
            invoke(['clang', '-c', 'entry.s', '-o', name], work)
        for name, code in [(b'a\xff.o', 7), (b'a\xc3.o', 7), ('a�.o'.encode(), 9), (b'-a\xff.o', 7)]:
            compile(b'./'+name, code)
        (work / 'tag.s').write_text('.section .tag,"a"\n.byte 17\n')
        invoke(['clang', '-c', 'tag.s', '-o', b'tag\xff.o'], work)
        marker = '--bald-internal-native-file=ff'
        header = '--bald-internal-native-argv-v1'
        for flavor in ['ld', 'ld.lld']:
            linker = work / flavor
            cases = [('ff', [b'a\xff.o'], 7), ('c3', [b'a\xc3.o'], 7),
                     ('replacement-control', ['a�.o'], 9), ('dash-after-separator', ['--', b'-a\xff.o'], 7)]
            for label, inputs, expected in cases:
                out = work / 'out'
                r = invoke([linker, '-e', '_start', '-o', out, *inputs], work)
                assert subprocess.run([out], timeout=10).returncode == expected
                rows.append(dict(flavor=flavor, case=label, command=r, exit=expected))
            for decoy in [marker, header, '--bald-internal-literal-file=abcd']:
                compile(decoy, 9)
                (work / 'literal.rsp').write_text('-- "'+decoy+'"\n')
                out = work / 'out'
                r = invoke([linker, '-e', '_start', '-o', out, b'tag\xff.o', '@literal.rsp'], work)
                assert subprocess.run([out], timeout=10).returncode == 9
                rows.append(dict(flavor=flavor, case='response-literal-decoy', name=decoy, command=r, exit=9))
            output_marker = '--bald-internal-native-file=output'
            (work / output_marker).unlink(missing_ok=True)
            r = invoke([linker, '-e', '_start', '-o', output_marker, b'a\xff.o'], work)
            assert subprocess.run([work / output_marker], timeout=10).returncode == 7
            rows.append(dict(flavor=flavor, case='literal-output-marker', command=r, exit=7))
            raw_output = b'output\xff'
            r = invoke([linker, '-e', '_start', '-o', raw_output, b'a\xff.o'], work, success=False)
            assert not (work / os.fsdecode(raw_output)).exists()
            rows.append(dict(flavor=flavor, case='unsupported-native-option-operand', command=r))
            cache = work / 'edit-cache'
            out = work / 'edited'
            for code in [7, 9, 7]:
                compile(b'./a\xff.o', code)
                r = invoke([linker, '-e', '_start', '-o', out, b'a\xff.o'], work, str(cache))
                assert subprocess.run([out], timeout=10).returncode == code
                fresh = work / 'fresh'
                invoke([linker, '-e', '_start', '-o', fresh, b'a\xff.o'], work)
                assert out.read_bytes() == fresh.read_bytes()
                rows.append(dict(flavor=flavor, case='native-content-edit', command=r, exit=code))
            compile(b'./a\xff.o', 7)
        out = work / 'flavored'
        r = invoke([bald, '-flavor', 'gnu', '-e', '_start', '-o', out, b'a\xff.o'], work)
        assert subprocess.run([out], timeout=10).returncode == 7
        rows.append(dict(case='explicit-flavor', command=r, exit=7))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(candidate_sha256=hashlib.sha256(bald.read_bytes()).hexdigest(), rows=rows), indent=2)+'\n')
    print(f'{len(rows)} native argv, literal-marker and content-edit cases pass')


if __name__ == '__main__':
    main()
