#!/usr/bin/env python3
"""Record full-link ASCIZ/ASSERT byte-string comparisons with GNU ld and LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(argv):
    return subprocess.run(list(map(str, argv)), capture_output=True, timeout=120,
                          env={**os.environ, 'BALD_CACHE': '0'})


def section(data, wanted):
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names_index = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size)
               for i in range(count)]
    names = headers[names_index]
    names = data[names[4]:names[4] + names[5]]
    for header in headers:
        name = names[header[0]:].split(b'\0', 1)[0]
        if name == wanted:
            return data[header[4]:header[4] + header[5]].hex()
    raise AssertionError(wanted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--family', choices=['asciz', 'assert'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    tools = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    candidate = args.bald.resolve()
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    strings = {'empty': b'', 'ascii': b'hello', 'unicode': 'café'.encode(),
               'replacement': '\ufffd'.encode(), 'raw_ff': b'a\xffz',
               'raw_80': b'a\x80z', 'truncated': b'a\xc3z'}
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-string-bytes-') as directory:
        work = Path(directory)
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['clang', '-c', work / 'entry.s', '-o', work / 'entry.o'])
        assert compiled.returncode == 0, compiled.stderr
        for mode, reference in tools.items():
            for route in ['direct', 'include']:
                for context in (['body'] if args.family == 'asciz' else ['top', 'body']):
                    for condition in ([1] if args.family == 'asciz' else [1, 0]):
                        for label, value in strings.items():
                            command = (b'ASCIZ "' + value + b'"' if args.family == 'asciz' else
                                       b'ASSERT(' + str(condition).encode() + b', "' + value + b'")')
                            layout = b'SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .payload : { BYTE(0x41); '
                            script = (command + b';\n' if context == 'top' else b'') + layout
                            if context == 'body':
                                script += command + b'; '
                            script += b'BYTE(0x5a); } }\n'
                            (work / 'included.ld').write_bytes(script)
                            wrapper = (script if route == 'direct' else
                                       f'INCLUDE "{work / "included.ld"}"\n'.encode())
                            (work / 'layout.ld').write_bytes(wrapper)
                            row = dict(mode=mode, route=route, context=context, condition=condition,
                                       label=label, value_hex=value.hex(), script_hex=script.hex(),
                                       wrapper_hex=wrapper.hex())
                            for name, linker in [('reference', reference),
                                                 ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                                out = work / name
                                out.unlink(missing_ok=True)
                                argv = [linker, '-T', work / 'layout.ld', work / 'entry.o', '-o', out]
                                linked = run(argv)
                                record = {'command': list(map(str, argv)), 'returncode': linked.returncode,
                                          'stderr_hex': linked.stderr.hex(),
                                          'stderr': linked.stderr.decode(errors='replace'),
                                          'output_exists': out.exists()}
                                if linked.returncode == 0:
                                    data = out.read_bytes()
                                    record['payload_hex'] = section(data, b'.payload')
                                    record['native_exit'] = run([out]).returncode
                                    assert record['native_exit'] == 7, record
                                    expected = (b'A' + value + b'\0Z' if args.family == 'asciz' and mode == 'gnu'
                                                else b'AZ')
                                    assert record['payload_hex'] == expected.hex(), record
                                else:
                                    assert not out.exists(), record
                                row[name] = record
                            row['acceptance_matches'] = ((row['reference']['returncode'] == 0) ==
                                                         (row['candidate']['returncode'] == 0))
                            # Raw messages must be present even on intentionally failing assertions.
                            row['candidate_preserves_failed_message'] = (None if condition else
                                                                        value in bytes.fromhex(row['candidate']['stderr_hex']))
                            rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate_build_source': args.build_source,
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest(),
              'assembly': assembly, 'family': args.family,
              'references': {mode: {'path': str(p),
                                    'version': run([p, '--version']).stdout.decode().splitlines()[0],
                                    'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for mode, p in tools.items()},
              'cases': len(rows),
              'acceptance_mismatches': sum(not row['acceptance_matches'] for row in rows),
              'successful_images': sum(row[n]['returncode'] == 0 for row in rows for n in ['reference', 'candidate']),
              'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print({k: report[k] for k in ['family', 'cases', 'acceptance_mismatches', 'successful_images']})


if __name__ == '__main__':
    main()
