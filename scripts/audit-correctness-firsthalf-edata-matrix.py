#!/usr/bin/env python3
"""Read-only GNU boundary-symbol oracle matrix; separate inherited differences."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from correctness_elf_support import Elf
from bench_env import controlled_environment

SYMBOLS = ['_edata', '__bss_start', '_end']


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def facts(path):
    image = Elf(path)
    names = {image.headers.index(header): name for name, header in image.sections.items()}
    symbols = {}
    for name in SYMBOLS:
        value, size, kind, binding, index, visibility = image.symbols()[name]
        owner = names.get(index, {0xfff1: 'ABS', 0xfff2: 'COMMON'}.get(index, str(index)))
        symbols[name] = {'value': value, 'hex': hex(value), 'owner': owner, 'section_index': index,
                         'size': size, 'type': kind, 'binding': binding, 'visibility': visibility}
    sections = {name: {'address': header[3], 'size': header[5], 'flags': header[2], 'type': header[1]}
                for name, header in image.sections.items() if header[2] & 2}
    return {'symbols': symbols, 'sections': sections,
            'edata_minus_bss_start': symbols['_edata']['value'] - symbols['__bss_start']['value'],
            'end_minus_bss_start': symbols['_end']['value'] - symbols['__bss_start']['value']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'integration-baseline', 'candidate', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    binaries = {'gnu': Path(shutil.which('ld')).resolve(), 'frozen': args.baseline.resolve(),
                'integration': args.integration_baseline.resolve(), 'candidate': args.candidate.resolve()}
    drivers = {}
    for arm, binary in binaries.items():
        folder = root / arm
        folder.mkdir()
        driver = folder / 'ld'
        driver.symlink_to(binary)
        drivers[arm] = driver
    report = {'symbols': SYMBOLS, 'harness_sha256': sha(__file__), 'rows': [],
              'binaries': {arm: {'path': str(path), 'sha256': sha(path)} for arm, path in binaries.items()}}
    styles = [('default', None)] + [(direction + '-' + target[1:], (direction, target))
        for direction in ['before', 'after'] for target in ['.data', '.data1', '.bss']]
    styles.append(('low-vma-after-bss', ('after', '.bss')))
    for data in [False, True]:
        for bss in ['empty', 'empty-aligned', 'nonempty-aligned']:
            for style, insertion in styles:
                folder = root / ('data-' + str(int(data)) + '-bss-' + bss + '-' + style)
                folder.mkdir()
                source = ('.text\n.globl _start\n_start: lea _edata(%rip),%rax; '
                    'lea __bss_start(%rip),%rbx; lea _end(%rip),%rcx; ret\n'
                    '.section .ro_probe,"a",@progbits\n.byte 7\n.data\n' +
                    ('.long 0x12345678\n' if data else '') +
                    '.section .data1,"aw",@progbits\n.bss\n' +
                    ('.p2align 12\n' if 'aligned' in bss else '') +
                    ('.space 32\n' if bss == 'nonempty-aligned' else '') +
                    '.section .note.GNU-stack,"",@progbits\n')
                (folder / 'entry.s').write_text(source)
                assembled = subprocess.run(['as', folder / 'entry.s', '-o', folder / 'entry.o'], env=env, capture_output=True)
                assert assembled.returncode == 0, assembled.stderr
                flags = []
                if insertion:
                    direction, target = insertion
                    address = ' 0x1000' if style == 'low-vma-after-bss' else ''
                    (folder / 'insert.ld').write_text('SECTIONS { .ro_probe' + address +
                        ' : { *(.ro_probe) } } INSERT ' + direction.upper() + ' ' + target + ';\n')
                    flags = ['-T', folder / 'insert.ld']
                row = {'case': folder.name, 'initialized_data': data, 'bss': bss, 'style': style, 'arms': {}}
                for arm, driver in drivers.items():
                    image = folder / arm
                    command = [driver, *([] if arm == 'gnu' else ['--no-fork', '--threads=1']),
                               *flags, folder / 'entry.o', '-o', image]
                    result = subprocess.run(command, env=env, capture_output=True, timeout=60)
                    (folder / (arm + '.stderr')).write_bytes(result.stderr)
                    for tool in ['nm', 'readelf']:
                        if not result.returncode:
                            output = subprocess.run([tool, *(['-SWl'] if tool == 'readelf' else []), image],
                                                    env=env, capture_output=True)
                            (folder / (arm + '.' + tool)).write_bytes(output.stdout + output.stderr)
                    row['arms'][arm] = {'status': result.returncode, 'command': list(map(str, command)),
                                        'stderr': result.stderr.decode(errors='replace')}
                    if not result.returncode:
                        row['arms'][arm]['facts'] = facts(image)
                changes = {}
                for symbol in SYMBOLS:
                    def record(arm):
                        return row['arms'][arm].get('facts', {}).get('symbols', {}).get(symbol, {})
                    def classify(field):
                        def metric(arm):
                            item = record(arm)
                            if field == 'whole':
                                return tuple(item.get(key) for key in ['value', 'owner', 'size', 'type', 'binding', 'visibility'])
                            return item.get(field)
                        expected, original, integrated, candidate = [metric(arm) for arm in binaries]
                        if candidate == expected:
                            category = 'matches GNU'
                        elif original == expected:
                            category = 'new regression versus frozen baseline'
                        elif candidate == original:
                            category = 'inherited frozen-baseline difference'
                        else:
                            category = 'changed existing difference'
                        return {'category': category, 'integration_baseline_matches_gnu': integrated == expected}
                    changes[symbol] = classify('value')
                    changes[symbol]['owner'] = classify('owner')
                    changes[symbol]['whole_symbol'] = classify('whole')
                row['classification'] = changes
                report['rows'].append(row)
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                new = [name for name, change in changes.items() if change['category'].startswith('new regression')]
                if new:
                    print(row['case'], 'NEW', ','.join(new), flush=True)
    report['cases'] = len(report['rows'])
    report['new_regressions'] = [{'case': row['case'], 'symbol': name}
        for row in report['rows'] for name, change in row['classification'].items()
        if change['category'].startswith('new regression')]
    report['new_owner_regressions'] = [{'case': row['case'], 'symbol': name}
        for row in report['rows'] for name, change in row['classification'].items()
        if change['owner']['category'].startswith('new regression')]
    report['new_whole_symbol_regressions'] = [{'case': row['case'], 'symbol': name}
        for row in report['rows'] for name, change in row['classification'].items()
        if change['whole_symbol']['category'].startswith('new regression')]
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': report['cases'], 'new_value_regressions': report['new_regressions'], 'new_owner_regressions': report['new_owner_regressions']}))


if __name__ == '__main__':
    main()
