#!/usr/bin/env python3
"""Check GNU MEMORY/REGION_ALIAS/PHDRS byte identities against distinct decoys."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

_support = runpy.run_path(str(Path(__file__).with_name('discover-correctness-feature-tokens.py')))
run, digest, chosen = (_support[name] for name in ['run', 'digest', 'chosen'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--build-source', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    candidate = a.bald.resolve()
    assembly = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-region-phdr-bytes-') as directory:
        w = Path(directory)
        (w / 'ld').symlink_to(candidate)
        (w / 'entry.s').write_text(assembly)
        r = run(['as', w / 'entry.s', '-o', w / 'entry.o'])
        assert r.returncode == 0, r.stderr
        for family in ['region', 'alias', 'phdr']:
            for suffix in [b'\xff', b'\xc3', b'ascii', 'é'.encode(), '�'.encode()]:
                name = b'"id_' + suffix + b'"'
                decoy = b'"decoy_\xef\xbf\xbd"' if suffix == '�'.encode() else b'"id_\xef\xbf\xbd"'
                if family == 'region':
                    script = (b'MEMORY { ' + decoy + b' : ORIGIN = 0x600000, LENGTH = 0x20000 '
                              + name + b' : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                              b'SECTIONS { .text : { *(.text) } > ' + name +
                              b' chosen = ORIGIN(' + name + b') + LENGTH(' + name + b'); }')
                elif family == 'alias':
                    script = (b'MEMORY { good : ORIGIN = 0x400000, LENGTH = 0x10000 '
                              b'bad : ORIGIN = 0x600000, LENGTH = 0x20000 } '
                              b'REGION_ALIAS(' + decoy + b', bad) REGION_ALIAS(' + name + b', good) '
                              b'SECTIONS { .text : { *(.text) } > ' + name +
                              b' chosen = ORIGIN(' + name + b') + LENGTH(' + name + b'); }')
                else:
                    script = (b'PHDRS { ' + decoy + b' PT_LOAD FLAGS(6); ' + name + b' PT_LOAD FLAGS(5); } '
                              b'SECTIONS { . = 0x400000; .text : { *(.text) } :' + name +
                              b' . = 0x600000; .decoy : { BYTE(99) } :' + decoy + b' chosen = 0x410000; }')
                for route in ['direct', 'include']:
                    (w / 'included.ld').write_bytes(script)
                    actual = script if route == 'direct' else f'INCLUDE "{w / "included.ld"}"'.encode()
                    (w / 'layout.ld').write_bytes(actual)
                    row = {'family': family, 'route': route, 'suffix_hex': suffix.hex(),
                           'script_hex': actual.hex(), 'included_script_hex': script.hex()}
                    for label, linker in [('reference', Path('/usr/bin/ld')), ('candidate', w / 'ld')]:
                        image = w / label
                        image.unlink(missing_ok=True)
                        command = [linker, '-T', w / 'layout.ld', w / 'entry.o', '-o', image]
                        r = run(command)
                        record = {'command': list(map(str, command)), 'status': r.returncode,
                                  'stderr': r.stderr.decode(errors='replace'),
                                  'stderr_hex': r.stderr.hex(), 'output_exists': image.exists()}
                        if r.returncode == 0:
                            record.update(chosen(image))
                            data = image.read_bytes()
                            entry, phoff = struct.unpack_from('<QQ', data, 24)
                            stride, count = struct.unpack_from('<HH', data, 54)
                            segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * stride)
                                        for i in range(count)]
                            record['entry'] = entry
                            record['entry_load_flags'] = [s[1] for s in segments
                                                          if s[0] == 1 and s[3] <= entry < s[3] + s[6]]
                            record['native_exit'] = run([image]).returncode
                            assert record['value'] == 0x410000 and entry == 0x400000, record
                            assert record['native_exit'] == 7 and record['entry_load_flags'] == [5], record
                        else:
                            assert not image.exists(), record
                        row[label] = record
                    row['matches'] = all(row['reference'].get(k) == row['candidate'].get(k)
                                         for k in ['status', 'value', 'entry', 'entry_load_flags', 'native_exit'])
                    assert row['reference']['status'] == 0, row
                    assert row['matches'] == (suffix not in [b'\xff', b'\xc3']), row
                    rows.append(row)
    report = {'recording_source': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
              'build_source': a.build_source, 'candidate_sha256': digest(candidate),
              'reference_version': run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0],
              'reference_sha256': digest(Path('/usr/bin/ld')), 'assembly': assembly,
              'cases': len(rows), 'mismatches': sum(not r['matches'] for r in rows), 'rows': rows}
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f"{report['cases']} pairs, {report['mismatches']} mismatches")


if __name__ == '__main__':
    main()
