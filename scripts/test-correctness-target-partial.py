#!/usr/bin/env python3
"""F184-R2/R3/R4/R5: ELF32/64, partial/final, no-input and CLI controls."""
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
    assert data[:4] == b'\x7fELF'
    return {'class': data[4], 'endian': data[5], 'osabi': data[7],
            'type': struct.unpack_from('<H', data, 16)[0],
            'machine': struct.unpack_from('<H', data, 18)[0]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bald', type=Path, required=True)
    p.add_argument('--lld', type=Path, required=True)
    p.add_argument('--source', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--audit', action='store_true', help='Retain all comparison failures for diagnosis')
    args = p.parse_args()
    rows = []
    def compare(condition, row, reason):
        if not condition:
            row.setdefault('discrepancies', []).append(reason)
            assert args.audit or row.get('unsupported_bfd_conversion') or row.get('unsupported_compatibility_option'), (reason, row)
    candidate = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': args.lld.absolute()}
    with tempfile.TemporaryDirectory(prefix='target-partial-') as directory:
        work = Path(directory)

        def run(command, cache='off'):
            command = list(map(str, command))
            result = subprocess.run(command, cwd=work, capture_output=True, timeout=60,
                                    env={**os.environ, 'BALD_CACHE': cache})
            return dict(command=command, status=result.returncode,
                        stderr=result.stderr.decode(errors='backslashreplace'))

        drivers = {}
        for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
            drivers[mode] = work / name
            drivers[mode].symlink_to(candidate)
        for bits in [32, 64]:
            code = ('mov $1,%eax; mov $7,%ebx; int $0x80' if bits == 32 else
                    'mov $60,%eax; mov $7,%edi; syscall')
            assembly = '.global _start\n.text\n_start: ' + code + '\n'
            (work / 'entry.s').write_text(assembly)
            assert run(['as', '--' + str(bits), 'entry.s', '-o', 'entry.o'])['status'] == 0
            architecture = 'i386' if bits == 32 else 'i386:x86-64'
            foreign = 'i386:x86-64' if bits == 32 else 'i386'
            fmt = 'elf32-i386' if bits == 32 else 'elf64-x86-64'
            other_format = 'elf64-x86-64' if bits == 32 else 'elf32-i386'
            directives = [
                b'', f'OUTPUT_FORMAT({fmt})'.encode(),
                f'OUTPUT_FORMAT("{fmt}")'.encode(),
                f'OUTPUT_FORMAT(elf{bits}-little)'.encode(),
                f'OUTPUT_FORMAT({other_format})'.encode(),
                f'OUTPUT_FORMAT({fmt}-junk)'.encode(),
                f'OUTPUT_FORMAT({fmt} , {fmt} , {fmt})'.encode(),
                f'OUTPUT_FORMAT(elf{bits}-little , elf{bits}-big , {fmt})'.encode(),
                f'OUTPUT_FORMAT({fmt}) OUTPUT_FORMAT(elf{bits}-little)'.encode(),
                f'OUTPUT_FORMAT(elf{bits}-little) OUTPUT_FORMAT({fmt})'.encode(),
                f'OUTPUT_ARCH({architecture})'.encode(),
                f'OUTPUT_ARCH({architecture}:intel)'.encode(),
                f'OUTPUT_ARCH({foreign})'.encode(),
                b'OUTPUT_ARCH(garbage)', b'OUTPUT_ARCH()',
                b'OUTPUT_ARCH("raw-\xff")',
                f'OUTPUT_ARCH(/* ) */ {architecture})'.encode(),
                f'OUTPUT_ARCH({architecture} # )\n)'.encode(),
                f'OUTPUT_ARCH({foreign}) OUTPUT_ARCH({architecture})'.encode(),
                f'OUTPUT_ARCH({architecture}) OUTPUT_ARCH({foreign})'.encode(),
            ]
            directives = [(directive, []) for directive in directives]
            directives.append((f'OUTPUT_FORMAT(elf{bits}-little , elf{bits}-big , {fmt})'.encode(), ['-EL']))
            for mode, reference in references.items():
                for partial in [False, True]:
                    layout = (b'SECTIONS { . = 0; .text : { *(.text) } }' if partial else
                              b'SECTIONS { . = 0x400000; .text : { *(.text) } }')
                    for route in ['explicit', 'include', 'positional']:
                        retained = work / 'retained'
                        retained.unlink(missing_ok=True)
                        for directive, format_flags in directives:
                            body = directive + b'\n' + layout
                            (work / 'body.ld').write_bytes(body)
                            script = b'INCLUDE body.ld' if route == 'include' else body
                            (work / 'layout.ld').write_bytes(script)
                            options = ['-m', 'elf_i386' if bits == 32 else 'elf_x86_64', *format_flags]
                            options += ['-r'] if partial else []
                            options += ['layout.ld'] if route == 'positional' else ['-T', 'layout.ld']
                            row = dict(bits=bits, mode=mode, partial=partial, route=route,
                                       script_hex=script.hex(), body_hex=body.hex(), assembly=assembly, format_flags=format_flags,
                                       unsupported_bfd_conversion=directive == f'OUTPUT_FORMAT({other_format})'.encode())
                            before = digest(retained) if retained.exists() else None
                            for label, tool in [('reference', reference), ('fresh', drivers[mode]),
                                                ('retained', drivers[mode])]:
                                image = retained if label == 'retained' else work / label
                                if label != 'retained':
                                    image.unlink(missing_ok=True)
                                flags = (['--no-fork', '--threads=1'] if label != 'reference' else
                                         ['--threads=1'] if mode == 'lld' else [])
                                result = run([tool, *flags, *options, 'entry.o', '-o', image],
                                             str(work / 'cache') if label == 'retained' else 'off')
                                result['published'] = image.exists()
                                if result['status'] == 0:
                                    result['elf'] = facts(image)
                                    result['sha256'] = digest(image)
                                    if bits == 64 and not partial and result['elf']['class'] == 2 and result['elf']['machine'] == 62:
                                        result['native_exit'] = run([image])['status']
                                        assert result['native_exit'] == 7, (row, label, result)
                                    if label == 'retained':
                                        assert result['sha256'] == row['fresh']['sha256'], row
                                else:
                                    assert result['stderr'], (row, label, result)
                                    if label != 'retained':
                                        assert not image.exists(), (row, label, result)
                                    else:
                                        after = digest(image) if image.exists() else None
                                        assert after is None or after == before, (row, result)
                                        result.update(previous_sha256=before, rejected_sha256=after)
                                row[label] = result
                            valid = row['reference']['status'] == 0
                            compare(all((row[k]['status'] == 0) == valid for k in ['fresh', 'retained']), row, 'acceptance')
                            if valid and row['fresh']['status'] == 0:
                                # OSABI is retained verbatim for audit; this task's target
                                # constraint is ELF class, endian, type and machine identity.
                                for key in ['class', 'endian', 'type', 'machine']:
                                    compare(row['reference']['elf'][key] == row['fresh']['elf'][key], row, 'ELF ' + key)
                            rows.append(row)
            # -A is a compatibility control; it must not override explicit script ARCH.
            for mode, reference in references.items():
                for arch in [architecture, foreign]:
                    for options in [['-A', foreign], ['--architecture=garbage']]:
                        (work / 'layout.ld').write_text(f'OUTPUT_ARCH({arch}) SECTIONS {{ . = 0; .text : {{ *(.text) }} }}')
                        row = dict(bits=bits, mode=mode, cli=options, arch=arch, partial=True, unsupported_compatibility_option=mode == 'lld')
                        for label, tool in [('reference', reference), ('fresh', drivers[mode])]:
                            image = work / label
                            image.unlink(missing_ok=True)
                            result = run([tool, '-m', 'elf_i386' if bits == 32 else 'elf_x86_64',
                                          '-r', *options, '-T', 'layout.ld', 'entry.o', '-o', image])
                            result['published'] = image.exists()
                            row[label] = result
                        compare((row['reference']['status'] == 0) == (row['fresh']['status'] == 0), row, 'CLI acceptance')
                        rows.append(row)
        for mode, reference in references.items():
            for directive in [b'OUTPUT_ARCH()', b'OUTPUT_ARCH(garbage)', b'OUTPUT_ARCH("raw-\xff")',
                              b'OUTPUT_FORMAT(elf64-x86-64)', b'OUTPUT_FORMAT(fake-x86-64)']:
                (work / 'layout.ld').write_bytes(directive + b' SECTIONS {}')
                row = dict(mode=mode, no_inputs=True, script_hex=(directive + b' SECTIONS {}').hex())
                for label, tool in [('reference', reference), ('fresh', drivers[mode])]:
                    image = work / label
                    image.unlink(missing_ok=True)
                    row[label] = run([tool, '-T', 'layout.ld', '-o', image])
                    compare(row[label]['status'] != 0 and row[label]['stderr'] and not image.exists(), row, label + ' no-input publication')
                rows.append(row)
        report = dict(source=args.source, candidate=str(candidate), candidate_sha256=digest(candidate),
                      tools={mode: dict(path=str(tool), sha256=digest(tool)) for mode, tool in references.items()},
                      comparisons=len(rows), discrepancies=sum(bool(row.get('discrepancies')) and not row.get('unsupported_bfd_conversion') and not row.get('unsupported_compatibility_option') for row in rows),
                      unsupported_conversion_discrepancies=sum(bool(row.get('discrepancies')) and bool(row.get('unsupported_bfd_conversion')) for row in rows),
                      unsupported_compatibility_option_discrepancies=sum(bool(row.get('discrepancies')) and bool(row.get('unsupported_compatibility_option')) for row in rows),
                      scope='Native ELF32/64 target identities and GNU CLI interactions, including generic EM_NONE. Cross-class BFD conversion and LLD handling of GNU-only -A compatibility options are recorded separately.', rows=rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(rows)} ELF32/64 target comparisons; {report["discrepancies"]} discrepant cases')


if __name__ == '__main__':
    main()
