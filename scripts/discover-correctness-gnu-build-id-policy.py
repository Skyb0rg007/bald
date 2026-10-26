#!/usr/bin/env python3
"""Compare build-ID warning/publication policy with GNU and LLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, cwd=None):
    return subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True,
                          timeout=120, env={**os.environ, 'BALD_CACHE': '0'})


def build_id(data):
    assert data[:6] == b'\x7fELF\x02\x01'
    offset = struct.unpack_from('<Q', data, 40)[0]
    size, count, names_index = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    names_header = headers[names_index]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    for header in headers:
        name = names[header[0]:].split(b'\0', 1)[0]
        if name == b'.note.gnu.build-id':
            note = data[header[4]:header[4] + header[5]]
            owner_size, desc_size, kind = struct.unpack_from('<III', note)
            assert note[12:12 + owner_size] == b'GNU\0' and kind == 3
            start = 12 + ((owner_size + 3) & ~3)
            assert len(note) >= start + desc_size
            return note[start:start + desc_size].hex()
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--lld', type=Path, required=True)
    parser.add_argument('--build-source', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve()
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    styles = ['nonexistent', '0x', '0x1', '0x123', '0xgg', '0x12gg', '0X12',
              'none', 'sha1', 'md5', '0x12', '0x1234']
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-gnu-build-id-policy-') as directory:
        work = Path(directory)
        (work / 'entry.s').write_text(assembly)
        compiled = run(['as', 'entry.s', '-o', 'entry.o'], work)
        assert compiled.returncode == 0, compiled.stderr
        for name in ['ld', 'ld.lld']:
            (work / name).symlink_to(candidate)
        for mode, ref in refs.items():
            for fatal in [False, True]:
                for style in styles:
                    row = {'mode': mode, 'fatal_warnings': fatal, 'style': style}
                    for label, linker in [('reference', ref), ('candidate', work / ('ld' if mode == 'gnu' else 'ld.lld'))]:
                        out = work / (label + '.out')
                        out.unlink(missing_ok=True)
                        command = [str(linker), '--build-id=' + style]
                        if fatal:
                            command.append('--fatal-warnings')
                        command += ['entry.o', '-o', out.name]
                        linked = run(command, work)
                        record = {'command': command, 'returncode': linked.returncode,
                                  'stderr': linked.stderr.decode(errors='replace'),
                                  'output_exists': out.exists()}
                        if out.exists():
                            data = out.read_bytes()
                            record['build_id'] = build_id(data)
                            record['sha256'] = hashlib.sha256(data).hexdigest()
                        if linked.returncode == 0:
                            record['native_exit'] = run([out], work).returncode
                            assert record['native_exit'] == 7, record
                        row[label] = record
                    def semantics(record):
                        desc = record.get('build_id')
                        # Hash bytes depend on the linker's complete output layout.
                        if style in ['sha1', 'md5'] and desc is not None:
                            desc = len(bytes.fromhex(desc))
                        return (record['returncode'] == 0, record['output_exists'], desc,
                                'warning' in record['stderr'].lower(), record.get('native_exit'))
                    row['matches'] = semantics(row['reference']) == semantics(row['candidate'])
                    rows.append(row)
    def identity(path):
        return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                'version': run([path, '--version']).stdout.decode().splitlines()[0]}
    report = {'candidate_build_source': args.build_source,
              'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'candidate': identity(candidate), 'references': {m: identity(p) for m, p in refs.items()},
              'assembler': identity(Path('/usr/bin/as')), 'assembly': assembly,
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} discrepancies")


if __name__ == '__main__':
    main()
