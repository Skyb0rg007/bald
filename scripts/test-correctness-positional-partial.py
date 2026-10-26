#!/usr/bin/env python3
"""F316: partial-link placement edits and independent final relocation consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def facts(path):
    data = path.read_bytes()
    wide = data[4] == 2
    assert data[:6] in [b'\x7fELF\x01\x01', b'\x7fELF\x02\x01']
    if wide:
        off = struct.unpack_from('<Q', data, 40)[0]
        stride, count, strings = struct.unpack_from('<HHH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * stride) for i in range(count)]
        phnum = struct.unpack_from('<H', data, 56)[0]
    else:
        off = struct.unpack_from('<I', data, 32)[0]
        stride, count, strings = struct.unpack_from('<HHH', data, 46)
        headers = [struct.unpack_from('<IIIIIIIIII', data, off + i * stride) for i in range(count)]
        phnum = struct.unpack_from('<H', data, 44)[0]
    names = headers[strings]
    names = data[names[4]:names[4] + names[5]]
    sections = {}
    relocations = []
    for h in headers:
        name = names[h[0]:].split(b'\0', 1)[0].decode()
        if h[1] == 1 and h[5]:
            sections[name] = dict(address=h[3], flags=h[2], bytes=data[h[4]:h[4] + h[5]].hex())
        if h[1] in [4, 9]:
            assert h[6] < len(headers) and headers[h[6]][1] == 2
            assert h[7] < len(headers)
            target = names[headers[h[7]][0]:].split(b'\0', 1)[0].decode()
            relocations.append(dict(section=name, target=target, entries=h[5] // h[9]))
    return dict(elf_class=data[4], machine=struct.unpack_from('<H', data, 18)[0],
                type=struct.unpack_from('<H', data, 16)[0], phnum=phnum,
                sections=sections, relocations=relocations)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    candidate = a.bald.resolve()
    rows = []
    with tempfile.TemporaryDirectory(prefix='positional-partial-') as directory:
        w = Path(directory)
        driver = w / 'ld'
        driver.symlink_to(candidate)

        def run(command, cache='off'):
            command = list(map(str, command))
            result = subprocess.run(command, cwd=w, capture_output=True, timeout=60,
                                    env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=command, status=result.returncode,
                        stderr=result.stderr.decode(errors='backslashreplace'))

        for bits in [32, 64]:
            for custom in [False, True]:
                text, data = ('.custom_text', '.custom_data') if custom else ('.text', '.data')
                for at in ['none', 'region', 'expression']:
                    for route in ['explicit', 'include', 'positional']:
                        for step, answer in enumerate([7, 9, 7]):
                            code = ('mov payload,%ebx; mov $1,%eax; int $0x80' if bits == 32 else
                                    'mov payload(%rip),%edi; mov $60,%eax; syscall')
                            assembly = '.global _start\n.text\n_start: ' + code + '\n.data\npayload: .long ' + str(answer) + '\n'
                            (w / 'entry.s').write_text(assembly)
                            assembled = run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'])
                            assert assembled['status'] == 0, assembled
                            # The unused assembler-created zero-length .bss is not a
                            # MEMORY orphan-placement control in this F316 fixture.
                            trimmed = run(['objcopy', '-R', '.bss', 'entry.o'])
                            assert trimmed['status'] == 0, trimmed
                            rom = '0x800000' if step != 1 else '0x900000'
                            script = ('MEMORY { run : ORIGIN = 0x400000, LENGTH = 0x10000 '
                                      'rom : ORIGIN = ' + rom + ', LENGTH = 0x10000 } SECTIONS { ')
                            for name, pattern in [(text, '.text'), (data, '.data')]:
                                script += name + ' : '
                                if at == 'expression':
                                    script += 'AT(' + rom + ') '
                                script += '{ *(' + pattern + ') } >run '
                                if at == 'region':
                                    script += 'AT>rom '
                            script += '}'
                            (w / 'body.ld').write_text(script)
                            (w / 'layout.ld').write_text('INCLUDE body.ld' if route == 'include' else script)
                            options = ['-m', 'elf_i386' if bits == 32 else 'elf_x86_64', '-r']
                            options += ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                            row = dict(bits=bits, custom=custom, at=at, route=route, step=step,
                                       script=script, assembly=assembly, answer=answer,
                                       input_preparation=[assembled, trimmed], input_sha256=digest(w / 'entry.o'))
                            for label, tool in [('reference', '/usr/bin/ld'), ('fresh', driver), ('retained', driver)]:
                                image = w / label
                                flags = [] if label == 'reference' else ['--no-fork', '--threads=1']
                                result = run([tool, *flags, *options, 'entry.o', '-o', image],
                                             str(w / 'cache') if label == 'retained' else 'off')
                                assert result['status'] == 0, (row, label, result)
                                result['elf'] = facts(image)
                                assert result['elf']['type'] == 1 and result['elf']['phnum'] == 0, row
                                assert result['elf']['machine'] == (3 if bits == 32 else 62), row
                                result['sha256'] = digest(image)
                                linked = w / (label + '-final')
                                consumer = run(['/usr/bin/ld', '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                                image, '-e', '_start', '-o', linked])
                                assert consumer['status'] == 0, (row, label, consumer)
                                result['consumer'] = consumer
                                if bits == 64:
                                    result['native_exit'] = run([linked])['status']
                                    assert result['native_exit'] == answer, row
                                row[label] = result
                            assert row['retained']['sha256'] == row['fresh']['sha256'], row
                            # GNU and Bald preserve the same relocated payloads. Record
                            # partial VMA differences separately: ET_REL is consumed by
                            # an independent final GNU link, which supplies final addresses.
                            ref_payloads = sorted(s['bytes'] for s in row['reference']['elf']['sections'].values())
                            got_payloads = sorted(s['bytes'] for s in row['fresh']['elf']['sections'].values())
                            assert ref_payloads == got_payloads, row
                            assert sum(x['entries'] for x in row['reference']['elf']['relocations']) == sum(x['entries'] for x in row['fresh']['elf']['relocations']), row
                            rows.append(row)
    report = dict(source=a.source, candidate=str(candidate), candidate_sha256=digest(candidate),
                  reference_sha256=digest(Path('/usr/bin/ld')), comparisons=len(rows), rows=rows)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} GNU partial-placement/edit/final-consumer comparisons pass')


if __name__ == '__main__':
    main()
