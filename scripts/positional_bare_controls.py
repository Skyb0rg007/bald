"""GNU default-tail and explicit-script controls for positional augmentation."""
import hashlib
import json
import subprocess
from pathlib import Path


def audit(gate, args, metadata, route_flags, native):
    pointer = '.long ' if args.elf32 else '.quad '
    code = ('mov $7,%ebx\nmov $1,%eax\nint $0x80' if args.elf32
            else 'mov $7,%edi\nmov $60,%eax\nsyscall')
    storage = {
        'fixture': '.data\n.long 7\n',
        'data': '.data\n.long 7\n',
        'no-data': '',
        'bss': '.bss\n.space 8\n',
        'data-bss': '.data\n.long 7\n.bss\n.space 8\n',
        'unaligned': '.data\n.byte 7\n.bss\n.space 3\n',
        'page-end': '.data\n.space 4096\n',
    }
    programs = [
        '.data : { target = .; *(.data) } alias = target; after = .;',
        '.data : { target = .; } alias = target; after = .;',
        '.data : { alias = .; target = alias; *(.data) } after = .;',
        '.data : { target = ABSOLUTE(.); *(.data) } alias = target; after = .;',
        'before = .; .data : { target = .; *(.data) } alias = target; after = .;',
        '.data : { target = .; *(.data) } .bss : { alias = .; *(.bss) } after = .;',
        '.data : { target = 7; *(.data) } alias = target; after = .;',
    ]
    for mode in ['gnu', 'lld']:
        for route in ['positional', 'direct', 'include']:
            for source, body in storage.items():
                for policy, options in [
                    ('default', []), ('gc', ['--gc-sections']),
                    ('page8k', ['-z', 'max-page-size=8192']),
                    ('common2k', ['-z', 'common-page-size=2048']),
                    ('noseparate-fixed', ['-z', 'noseparate-code', '--section-start=.text=0x401000', '--section-start=.data=0x402000', '--section-start=.bss=0x403000']),
                ]:
                    if policy == 'noseparate-fixed' and route != 'positional':
                        continue
                    relocations = '' if source == 'fixture' else f'{pointer}target,alias,after\n'
                    assembly = f'.text\n.globl _start\n_start: {code}\n{relocations}{body}'
                    path = gate.directory(f'bare-{mode}-{route}-{source}-{policy}', assembly.encode())
                    if args.elf32:
                        subprocess.run([gate.assembler, '-m32', '-c', path / 'input.s', '-o', path / 'input.o'], check=True)
                    for edit, program in enumerate([*programs, programs[0], programs[0]]):
                        source_edit = assembly + ('.bss\n.space 17\n' if edit == len(programs) else '')
                        (path / 'input.s').write_text(source_edit)
                        command = [gate.assembler, *(['-m32'] if args.elf32 else []), '-c', path / 'input.s', '-o', path / 'input.o']
                        subprocess.run(command, check=True, capture_output=True)
                        script = path / 'script.ld'
                        prefix = '.text 0x400000 : { *(.text) } ' if route != 'positional' or mode == 'lld' else ''
                        suffix = ' .bss : { *(.bss) }' if route != 'positional' else ''
                        script.write_text('ENTRY(_start) SECTIONS { ' + prefix + program + suffix + ' }\n')
                        flags = route_flags(route, script, path)
                        if args.elf32:
                            flags = ['-m', 'elf_i386', *flags]
                        wanted = ['target', 'alias', 'after'] + (['before'] if 'before =' in program else [])
                        execute = native(7) if mode == 'gnu' and route == 'positional' and not args.elf32 else None
                        gate.link('bare-default-tail', mode, path, edit, [*options, *flags],
                                  lambda image: metadata(image, wanted, ['.text', '.data']), execute)
                        gate.rows[-1]['execution_boundary'] = ('ELF32 decode only' if args.elf32 else
                            'bare positional image executes exit 7' if execute else 'explicit script at zero: metadata only')
    gate.finish()
    report_path = gate.root / 'results.json'
    report = json.loads(report_path.read_text())
    report['runner_mode'] = 'F333-bare-default-tail'
    report['bare_runner_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report['elf32'] = args.elf32
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    if not report['passed']:
        raise SystemExit(1)
