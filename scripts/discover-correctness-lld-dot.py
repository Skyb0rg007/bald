#!/usr/bin/env python3
"""Full-link and native loader evidence for LLD dot expression provenance."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld


def run(args):
    return subprocess.run(list(map(str, args)), capture_output=True, timeout=60)


def symbols(path):
    data = path.read_bytes()
    start = struct.unpack_from('<Q', data, 40)[0]
    stride, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, start + i * stride)
               for i in range(count)]
    result = {}
    for header in headers:
        if header[1] != 2:
            continue
        strings = headers[header[6]]
        names = data[strings[4]:strings[4] + strings[5]]
        for pos in range(header[4], header[4] + header[5], header[9]):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, pos)
            name = names[name:].split(b'\0', 1)[0].decode()
            if name in ['chosen', 'start']:
                result[name] = {'value': value, 'section': index}
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--expect-fixed', action='store_true', help='require metadata and loader fixes')
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build-source', help='Source commit used for the supplied binary')
    parser.add_argument('--builtins', action='store_true', help='Audit dot-consuming builtins')
    args = parser.parse_args()
    candidate = args.bald.resolve()
    reference = reference_lld('ld.lld')
    expressions = ['. + 3', '3 + .', '. - 0', 'A - .', 'B - .',
                   'A + .', '. + A', '. + .', '.', 'A + 3', 'B - A',
                   'ABSOLUTE(.) + 3', '7']
    affected = 8
    runtime_expressions = ['. + 3', '3 + .', '. - 0', 'A + 3', 'ABSOLUTE(.) + 3']
    if args.builtins:
        expressions = ['ALIGN(.,1)', 'ALIGN(.,16)', 'SEGMENT_START("unused",. + 3)',
                       'ALIGN(ABSOLUTE(.),16)', 'ALIGN(A,16)',
                       'SEGMENT_START("unused",.)',
                       'SEGMENT_START("unused",ABSOLUTE(.))',
                       'SEGMENT_START("unused",A)']
        affected = 3
        runtime_expressions = expressions[:3] + [expressions[3], expressions[4]]
    rows, runtime = [], []
    with tempfile.TemporaryDirectory(prefix='bald-dot-') as temp:
        work = Path(temp)
        for flavor in ['ld', 'ld.lld']:
            (work / flavor).symlink_to(candidate)
        (work / 'entry.s').write_text('.global start\n.text\nstart: mov $7,%eax; ret\n.section .note.GNU-stack,"",@progbits\n')
        assert run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o']).returncode == 0
        for flavor, ref in [('ld', 'ld'), ('ld.lld', reference)]:
            for inside in [False, True]:
                for expr in expressions:
                    assignment = 'chosen = ' + expr + '; '
                    text = 'SECTIONS { . = 0x400000; .text : { A = .; *(.text) B = .; '
                    text += (assignment if inside else '') + '} '
                    text += ('' if inside else assignment) + '}'
                    (work / 'layout.ld').write_text(text)
                    results = {}
                    for label, tool in [('reference', ref), ('candidate', work / flavor)]:
                        out = work / (label + '.out')
                        out.unlink(missing_ok=True)
                        linked = run([tool, '-e', 'start', '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                        result = {'status': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if linked.returncode == 0:
                            result.update(symbols(out)['chosen'])
                        else:
                            assert not out.exists()
                        results[label] = result
                    a, b = results['reference'], results['candidate']
                    agrees = ((a['status'] == 0) == (b['status'] == 0)
                              and (a['status'] != 0 or all(a[k] == b[k] for k in ['value', 'section'])))
                    rows.append({'flavor': flavor, 'inside': inside, 'expression': expr,
                                 'agrees': agrees, **results})
        # Native dlopen/dlsym exposes the missing load-bias adjustment.
        for i, expr in enumerate(runtime_expressions):
            (work / 'layout.ld').write_text('''PHDRS {
text PT_LOAD FILEHDR PHDRS FLAGS(5); data PT_LOAD FLAGS(6);
dyn PT_DYNAMIC FLAGS(6); stack PT_GNU_STACK FLAGS(6); }
SECTIONS { . = SIZEOF_HEADERS;
.dynsym : { *(.dynsym) } :text .dynstr : { *(.dynstr) } :text
.hash : { *(.hash) } :text .gnu.hash : { *(.gnu.hash) } :text
.text : { A = .; *(.text) } :text chosen = ''' + expr + ''';
. = ALIGN(0x1000); .dynamic : { *(.dynamic) } :data :dyn }''')
            pair = {}
            for label, tool in [('reference', reference), ('candidate', work / 'ld.lld')]:
                out = work / f'{label}-{i}.so'
                linked = run([tool, '-shared', '-z', 'noexecstack', '-T', work / 'layout.ld', work / 'entry.o', '-o', out])
                assert linked.returncode == 0, linked.stderr
                decoded = symbols(out)
                lib = ctypes.CDLL(str(out))
                start = ctypes.cast(lib.start, ctypes.c_void_p).value
                chosen = ctypes.cast(lib.chosen, ctypes.c_void_p).value
                bias = start - decoded['start']['value']
                assert bias != 0
                expected = decoded['chosen']['value']
                if decoded['chosen']['section'] != 0xfff1:
                    expected += bias
                assert chosen == expected
                assert lib.start() == 7
                pair[label] = {'symbols': decoded, 'load_bias_nonzero': True,
                               'chosen_minus_start': chosen - start,
                               'chosen_rebased': decoded['chosen']['section'] != 0xfff1,
                               'start_returns': 7}
            runtime.append({'expression': expr, **pair})
        assert all(row['agrees'] for row in rows if row['flavor'] == 'ld' or row['inside'])
        assert all(row['agrees'] == args.expect_fixed for row in rows if row['flavor'] == 'ld.lld'
                   and not row['inside'] and row['expression'] in expressions[:affected])
        assert all(row['agrees'] for row in rows if row['expression'] in expressions[affected:])
        assert all(row['reference']['chosen_rebased'] and row['candidate']['chosen_rebased'] == args.expect_fixed
                   for row in runtime[:3])
        assert all(row['reference']['chosen_rebased'] == row['candidate']['chosen_rebased']
                   for row in runtime[3:])
    record = {'source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source, 'expected_fixed': args.expect_fixed,
              'candidate': str(candidate),
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'gnu_version': run(['ld', '--version']).stdout.decode().splitlines()[0],
              'lld_version': run([reference, '--version']).stdout.decode().strip(),
              'family': 'builtins' if args.builtins else 'arithmetic',
              'reproducer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'cases': rows, 'runtime': runtime}
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(f'{len(rows)} comparisons; {sum(not row["agrees"] for row in rows)} mismatches; {len(runtime)} native loader pairs')


if __name__ == '__main__':
    main()
