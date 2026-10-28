#!/usr/bin/env python3
"""Focused shipping-binary correctness guard; not the production 348-cell grid.

Uses one immutable chain corpus for both arms, alternating sample order, Linux
user-space retired instructions (perf), and separately timed direct links. 'cold' disables Bald's
reuse cache but keeps filesystem pages warm. 'null' preserves a separately
primed cache for each binary and validates the actual route from --stats.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import struct
import subprocess
import time

from bench_env import controlled_environment


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()


def normalize_gnu_image_bounds(data):
    """Remove only GNU's complete BSS-free default image-end symbol triple."""
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01':
        return data
    ehdr = struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    if ehdr[1] != 62:
        return data
    etype, _, version, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, names = ehdr
    if (version, ehsize, shsize) != (1, 64, 64) or not 0 < names < shnum:
        raise RuntimeError('unsupported ELF section-table layout for output comparison')
    if shoff + shnum * 64 != len(data):
        raise RuntimeError('unexpected bytes outside final ELF section table')
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64) for i in range(shnum)]
    tables = [i for i, h in enumerate(headers) if h[1] == 2]
    if not tables:
        return data
    if len(tables) != 1:
        raise RuntimeError('multiple ELF symbol tables in output comparison')
    symindex = tables[0]
    symtab = headers[symindex]
    if not 0 < symtab[6] < shnum or symtab[9] != 24 or symtab[5] % 24:
        raise RuntimeError('unsupported ELF symbol-table geometry')
    strindex, strtab = symtab[6], headers[symtab[6]]
    if strtab[1] != 3 or strtab[4] + strtab[5] > shoff or symtab[4] + symtab[5] > shoff:
        raise RuntimeError('invalid static symbol/string table range')
    strings = data[strtab[4]:strtab[4] + strtab[5]]
    if not strings or strings[0] != 0 or strings[-1] != 0:
        raise RuntimeError('invalid static symbol string table')
    wanted = {b'__bss_start', b'_edata', b'_end'}
    symbols, found = [], {}
    for i in range(symtab[5] // 24):
        at = symtab[4] + i * 24
        row = struct.unpack_from('<IBBHQQ', data, at)
        start = row[0]
        if start >= len(strings):
            raise RuntimeError('symbol name outside string table')
        end = strings.find(0, start)
        if end < 0:
            raise RuntimeError('unterminated symbol name')
        name = bytes(strings[start:end])
        symbols.append((at, row, start, end + 1))
        if name in wanted:
            if name in found:
                raise RuntimeError('duplicate GNU image-bound symbol')
            found[name] = i
    if not found:
        return data
    if set(found) != wanted:
        raise RuntimeError('incomplete GNU image-bound symbol triple')
    if etype != 2 or symtab[2:4] != (0, 0) or strtab[2:4] != (0, 0):
        raise RuntimeError('GNU bounds normalization requires static nonallocated metadata')
    if symtab[8] != 8 or strtab[8:] != (1, 0):
        raise RuntimeError('unexpected static symbol/string table alignment')
    allowed = {b'', b'.text', b'.rodata', b'.data', b'.bss', b'.comment', b'.symtab', b'.strtab', b'.shstrtab'}
    nametab = headers[names]
    section_names = data[nametab[4]:nametab[4] + nametab[5]]
    for i, h in enumerate(headers):
        end = section_names.find(0, h[0])
        if end < 0 or bytes(section_names[h[0]:end]) not in allowed:
            raise RuntimeError('unknown section layout for GNU bounds comparison')
        if h[1] not in (0, 1, 2, 3, 8) or h[6] == symindex:
            raise RuntimeError('section may require symbol-index rewriting')
        if h[1] == 8 and h[2] & 2 and h[5]:
            raise RuntimeError('GNU bounds normalization requires BSS-free output')
        if h[1] != 8 and h[4] + h[5] > shoff:
            raise RuntimeError('section payload overlaps final section table')
    payloads = sorted((h[4], h[4] + h[5]) for h in headers if h[1] != 8 and h[5])
    if any(a[1] > b[0] for a, b in zip(payloads, payloads[1:])):
        raise RuntimeError('overlapping ELF section payloads')
    bounds = [symbols[i][1] for i in found.values()]
    section = bounds[0][3]
    image_end = max(h[3] + h[5] for h in headers if h[2] & 2)
    if not 0 < section < shnum or not headers[section][2] & 2 or image_end >= 1 << 64:
        raise RuntimeError('GNU bounds lack an allocated image-end section')
    if headers[section][3] + headers[section][5] != image_end:
        raise RuntimeError('GNU bounds do not identify the final allocated section')
    for i in found.values():
        _, row, _, _ = symbols[i]
        if row[1:] != (16, 0, section, image_end, 0) or i < symtab[7]:
            raise RuntimeError('unexpected GNU image-bound symbol value or attributes')
    removed_names = sorted((symbols[i][2], symbols[i][3]) for i in found.values())
    if sum(end - start for start, end in removed_names) != 24 or any(a[1] > b[0] for a, b in zip(removed_names, removed_names[1:])):
        raise RuntimeError('GNU image-bound names overlap or have unexpected bytes')
    removed_rows = {symtab[4] + i * 24 for i in found.values()}
    for at, _, start, end in symbols:
        if at not in removed_rows and any(start < stop and begin < end for begin, stop in removed_names):
            raise RuntimeError('another symbol references removed GNU bound name bytes')
    removals = sorted([(at, at + 24) for at in removed_rows] + [(strtab[4] + start, strtab[4] + end) for start, end in removed_names])
    if any(a[1] > b[0] for a, b in zip(removals, removals[1:])):
        raise RuntimeError('overlapping GNU bounds metadata ranges')
    if phnum and (phsize != 56 or phoff + phnum * phsize > removals[0][0]):
        raise RuntimeError('unsupported ELF program-header table geometry')
    for i in range(phnum):
        phdr = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize)
        if phdr[2] + phdr[5] > removals[0][0]:
            raise RuntimeError('GNU bounds metadata overlaps a program-header payload')
    for i, h in enumerate(headers):
        if i not in (symindex, strindex) and h[1] != 8 and any(h[4] < end and start < h[4] + h[5] for start, end in removals):
            raise RuntimeError('GNU bounds metadata overlaps another section')

    def remap(offset, ranges):
        if any(start < offset < end for start, end in ranges):
            raise RuntimeError('ELF metadata offset points into removed bytes')
        return offset - sum(end - start for start, end in ranges if end <= offset)

    data = bytearray(data)
    for at, _, start, _ in symbols:
        if at not in removed_rows:
            struct.pack_into('<I', data, at, remap(start, removed_names))
    struct.pack_into('<Q', data, 40, remap(shoff, removals))
    for i, h in enumerate(headers):
        struct.pack_into('<Q', data, shoff + i * 64 + 24, remap(h[4], removals))
        if i in (symindex, strindex):
            struct.pack_into('<Q', data, shoff + i * 64 + 32, h[5] - (72 if i == symindex else 24))
    pieces, begin = [], 0
    for start, end in removals:
        pieces.append(data[begin:start])
        begin = end
    pieces.append(data[begin:])
    return b''.join(pieces)


def comparison_digest(path):
    data = bytearray(path.read_bytes())
    if data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', data, 18)[0] == 62:
        offset = struct.unpack_from('<Q', data, 32)[0]
        stride, count = struct.unpack_from('<HH', data, 54)
        for index in range(count):
            header = offset + index*stride
            if struct.unpack_from('<I', data, header)[0] == 0x6474e551:
                alignment = struct.unpack_from('<Q', data, header+48)[0]
                if alignment not in (0, 16):
                    raise RuntimeError(f'unexpected GNU_STACK alignment {alignment}')
                struct.pack_into('<Q', data, header+48, 0)
    return hashlib.sha256(normalize_gnu_image_bounds(data)).hexdigest()


def checked(command, **kwargs):
    result = subprocess.run(list(map(str, command)), capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{command!r}: {result.stderr.decode(errors="replace")}')
    return result


def corpus(root, count):
    configurations = [
        ('elf', 'x86_64-linux-gnu'), ('macho', 'x86_64-apple-macos11'),
        ('pe', 'x86_64-w64-windows-gnu'), ('wasm', 'wasm32-unknown-unknown'),
    ]
    jobs = []
    result = {}
    for name, target in configurations:
        folder = root/name
        folder.mkdir(parents=True, exist_ok=True)
        sources = []
        for index in range(count):
            next_index = index+1
            declaration = f'extern unsigned step{next_index}(unsigned);' if next_index < count else ''
            body = f'step{next_index}(value + val{index})' if next_index < count else f'value + val{index}'
            source = folder/f's{index:04}.c'
            source.write_text(f'{declaration}\nunsigned val{index}=1;\n'
                              f'const char text{index}[]="immutable payload {index}";\n'
                              f'unsigned step{index}(unsigned value){{return {body};}}\n')
            sources.append(source)
        source = folder/'entry.c'
        source.write_text('extern unsigned step0(unsigned); unsigned entry(unsigned value) { return step0(value); }\n')
        sources.append(source)
        for offset in range(0, len(sources), 16):
            batch = sources[offset:offset+16]
            jobs.append((folder, ['clang', '-target', target, '-c', '-O1', '-ffreestanding',
                        '-fno-stack-protector', '-fno-asynchronous-unwind-tables', *[source.name for source in batch]]))
        result[name] = [str(source.with_suffix('.o')) for source in sources]
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(lambda job: checked(job[1], cwd=job[0]), jobs))
    start = root/'elf'/'start.s'
    start.write_text('.text\n.globl _start\n_start:\nmov $1,%edi\ncall entry\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
    checked(['clang', '-c', start, '-o', start.with_suffix('.o')])
    result['elf'].append(str(start.with_suffix('.o')))
    script = root/'layout.ld'
    script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.comment) } }\n')
    archive = root/'libempty.a'
    archive.write_bytes(b'!<arch>\n')
    positional = []
    for index in range(8):
        path = root/f'search{index}.ld'
        path.write_text(f'SEARCH_DIR("{root}") INPUT(-lempty)\n')
        positional.append(str(path))
    return result, str(script), positional


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir', type=Path, required=True)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--baseline-source', default='unspecified')
    parser.add_argument('--candidate-source', default='unspecified')
    parser.add_argument('--objects', type=int, default=128)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--warmups', type=int, default=3)
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--include-dispatcher', action='store_true')
    parser.add_argument('--cross-cutting-controls', action='store_true', help='also measure response files, YAML records and both PE export producers')
    args = parser.parse_args()
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    objects, script, positional = corpus(args.work/'corpus', args.objects)
    if args.prepare_only:
        return
    arms = {'baseline': args.baseline_dir.resolve(), 'candidate': args.candidate_dir.resolve()}
    cpu = args.cpu if args.cpu is not None else max(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    environment = controlled_environment()
    environment['DEBUGINFOD_URLS'] = ''
    perf = subprocess.run(['perf', 'stat', '-x,', '-e', 'instructions:u', '--', 'true'], capture_output=True)
    use_perf = perf.returncode == 0
    cases = {
        'elf-objects': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', *objects['elf']]),
        'elf-script': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', '-T', script, *objects['elf']]),
        'elf-positional-search': ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', *objects['elf'], *positional]),
        'macho-objects': ('bald-macho', ['--no-fork', '--threads=1', '--stats', '-arch', 'x86_64', '-dylib', '-install_name', '/out', '-platform_version', 'macos', '11', '11', '-no_uuid', *objects['macho']]),
        'pe-objects': ('bald-pe', ['--no-fork', '--threads=1', '--stats', '-m', 'i386pep', '-e', 'entry', '--subsystem', 'console', *objects['pe']]),
        'wasm-objects': ('bald-wasm', ['--threads=1', '--stats', '--no-entry', '--export=entry', *objects['wasm']]),
    }
    if args.cross_cutting_controls:
        response = args.work / 'corpus' / 'ordinary.rsp'
        response.write_text('\n'.join(json.dumps(str(path)) for path in objects['elf']) + '\n')
        cases['elf-response'] = ('bald-elf', ['--no-fork', '--threads=1', '--stats', '-e', '_start', '@'+str(response)])
        stub = args.work / 'corpus' / 'records.tbd'
        stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /bench/stub\nexports:\n' + ''.join(f'  - targets: [ x86_64-macos ]\n    symbols: [ _external{i} ]\n' for i in range(4096)))
        cases['macho-tbd-records'] = ('bald-macho', [*cases['macho-objects'][1], str(stub)])
        exports_source = args.work / 'corpus' / 'exports.s'
        directives = ' '.join(f'-export:pub{i}=step{i}' for i in range(args.objects))
        exports_source.write_text('.section .drectve,"yn"\n.ascii " '+directives+'"\n')
        exports_object = exports_source.with_suffix('.o')
        checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', exports_source, '-o', exports_object])
        cases['pe-gnu-exports'] = ('bald-pe', [*cases['pe-objects'][1], str(exports_object)])
        windows_source = args.work / 'corpus' / 'windows-exports.s'
        windows_source.write_text(exports_source.read_text().replace('-export:', '/EXPORT:'))
        windows_object = windows_source.with_suffix('.o')
        checked(['clang', '--target=x86_64-w64-windows-gnu', '-c', windows_source, '-o', windows_object])
        cases['pe-windows-exports'] = ('bald-pe', [*cases['pe-objects'][1], str(windows_object)])
    if args.include_dispatcher:
        for name, (_, flags) in list(cases.items()):
            flavor = ['-flavor', 'wasm'] if name.startswith('wasm') else ['-flavor', 'darwin'] if name.startswith('macho') else []
            cases['dispatcher-'+name] = ('bald', [*flavor, *flags])
    report = {
        'created_utc': datetime.now(timezone.utc).isoformat(), 'host': platform.platform(),
        'source': {'baseline': args.baseline_source, 'candidate': args.candidate_source},
        'harness_sha256': digest(Path(__file__).resolve()),
        'tools': {tool: checked([tool, '--version']).stdout.decode(errors='replace').splitlines()[0]
                  for tool in ['clang', 'perf', 'node']},
        'cpu': cpu, 'c_objects_per_format': args.objects+1,
        'objects_per_format': {name: len(paths) for name, paths in objects.items()},
        'samples_per_cell': args.samples,
        'metric': 'perf instructions:u and separate direct-process wall_ms' if use_perf else 'subprocess wall_ms (perf unavailable)',
        'limits': ['Synthetic fixed-size chain, no native Apple/Windows execution; no production-grid qualification.',
                   'Filesystem and executable pages are warmed; cold means Bald cache disabled.',
                   'wall_ms times a separate direct pinned link with its own output/cache; concurrent host work may affect timing.',
                   'One linker thread, pinned CPU; default shipping allocator and features.',
                   'Timing and instruction runs use distinct output paths/caches; each compares bytes across arms. Mach-O paths share basename out to pin the codesign identifier in both arms.',
                   'ELF64/x86-64 GNU_STACK p_align0/16 is normalized for intentional F359; raw per-arm hashes retained.',
                   'The full GNU default __bss_start/_edata/_end triple is removed only for verified BSS-free static outputs: exact global/default/NOTYPE/zero-size image-end definitions, unshared name bytes, no symbol-index consumers; all other payloads and flags remain byte compared.',
                   'Mach-O install-name leaf out matches the output basename, pinning old/new F1084 code-signature identity while retaining full-byte comparison and signing.',
                   'ELF null controls request four spare program headers in both arms, matching the new incremental default while preserving equal output policy.'],
        'environment': {key: environment.get(key) for key in ['BALD_CACHE', 'LD_PRELOAD', 'MALLOC_CONF', 'LANG', 'LC_ALL', 'TZ']},
        'binaries': {}, 'input_sha256': {}, 'cells': [], 'schedule': [],
    }
    for arm, directory in arms.items():
        report['binaries'][arm] = {binary: {'path': str(directory/binary), 'sha256': digest(directory/binary)}
            for binary in sorted({case[0] for case in cases.values()})}
    for path in sorted((args.work/'corpus').rglob('*')):
        if path.is_file():
            report['input_sha256'][str(path.relative_to(args.work))] = digest(path)
    def save():
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2)+'\n')
    for name, (binary, flags) in cases.items():
        for route in ['cold', 'null']:
            rows = {arm: [] for arm in arms}
            commands, envs, wall_commands, wall_envs = {}, {}, {}, {}
            for arm, directory in arms.items():
                folder = args.work/name/route/arm
                folder.mkdir(parents=True, exist_ok=True)
                matched_headers = ['--spare-program-headers=4'] if route == 'null' and 'elf-' in name else []
                commands[arm] = [str(directory/binary), *flags, *matched_headers,
                                 *(['--incremental'] if route == 'null' else []), '-o', str(folder/'out')]
                envs[arm] = dict(environment, BALD_CACHE=str(folder/'cache') if route == 'null' else 'off')
                wall_output = folder/'wall'/'out' if 'macho-' in name else folder/'wall-out'
                wall_output.parent.mkdir(parents=True, exist_ok=True)
                wall_commands[arm] = [*commands[arm][:-1], str(wall_output)]
                wall_envs[arm] = dict(environment, BALD_CACHE=str(folder/'wall-cache') if route == 'null' else 'off')
                for _ in range(args.warmups+1):
                    checked(wall_commands[arm], env=wall_envs[arm])
                warm_command = []
                if use_perf:
                    warm_command += ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(folder/'perf.csv'), '--']
                warm_command += commands[arm]
                for _ in range(args.warmups+1):
                    checked(warm_command, env=envs[arm])
            for sample in range(args.samples):
                order = ['baseline', 'candidate'] if sample % 2 == 0 else ['candidate', 'baseline']
                report['schedule'].append({'case': name, 'route': route, 'sample': sample, 'order': order})
                for arm in order:
                    folder = args.work/name/route/arm
                    perf_path = folder/'perf.csv'
                    command = []
                    if use_perf:
                        command += ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(perf_path), '--']
                    command += commands[arm]
                    start = time.perf_counter_ns()
                    linked = checked(command, env=envs[arm])
                    elapsed = (time.perf_counter_ns()-start)/1_000_000
                    stderr = linked.stderr.decode(errors='replace')
                    null = re.search(r'(?m)^bald: null-link:\s+[0-9.]+\s+ms\b', stderr) is not None
                    if route == 'null' and not null:
                        raise RuntimeError(f'{name}/{arm}: expected actual null route; got {stderr}')
                    if route == 'cold' and null:
                        raise RuntimeError(f'{name}/{arm}: cache-off unexpectedly null')
                    instructions = None
                    perf_text = perf_path.read_text() if use_perf else ''
                    if use_perf:
                        counters = [line.split(',')[0] for line in perf_text.splitlines() if ',instructions:u,' in line]
                        if len(counters) != 1 or not counters[0].isdigit():
                            raise RuntimeError(f'bad perf counter: {perf_text}')
                        instructions = int(counters[0])
                    wall_start = time.perf_counter_ns()
                    wall_linked = checked(wall_commands[arm], env=wall_envs[arm])
                    wall_elapsed = (time.perf_counter_ns()-wall_start)/1_000_000
                    wall_stderr = wall_linked.stderr.decode(errors='replace')
                    wall_null = re.search(r'(?m)^bald: null-link:\s+[0-9.]+\s+ms\b', wall_stderr) is not None
                    if (route == 'null') != wall_null:
                        raise RuntimeError(f'{name}/{arm}: incorrect direct-wall route: {wall_stderr}')
                    output_hash = digest(folder/'out')
                    rows[arm].append({'sample': sample, 'wall_ms': wall_elapsed, 'perf_launcher_wall_ms': elapsed, 'instructions': instructions,
                                      'output_sha256': output_hash, 'wall_output_sha256': digest(Path(wall_commands[arm][-1])),
                                      'comparison_sha256': comparison_digest(folder/'out'),
                                      'wall_comparison_sha256': comparison_digest(Path(wall_commands[arm][-1])), 'null_route': null, 'wall_null_route': wall_null,
                                      'stderr': stderr, 'wall_stderr': wall_stderr, 'perf_stat': perf_text})
            if any(len({row[key] for row in samples}) != 1 for samples in rows.values()
                   for key in ['output_sha256', 'wall_output_sha256']):
                raise RuntimeError(f'{name}/{route}: a binary produced unstable output bytes')
            hashes = {row['comparison_sha256'] for samples in rows.values() for row in samples}
            if len(hashes) != 1:
                raise RuntimeError(f'{name}/{route}: baseline/candidate outputs differ: {hashes}')
            wall_hashes = {row['wall_comparison_sha256'] for samples in rows.values() for row in samples}
            if len(wall_hashes) != 1:
                raise RuntimeError(f'{name}/{route}: baseline/candidate wall outputs differ: {wall_hashes}')
            if 'elf-' in name:
                for arm in arms:
                    output = args.work/name/route/arm/'out'
                    executed = subprocess.run([str(output)], timeout=10)
                    if executed.returncode != (args.objects+1) % 256:
                        raise RuntimeError(f'bad native ELF chain exit {executed.returncode}')
            if name.endswith('wasm-objects'):
                for arm in arms:
                    checked(['node', '-e', 'const fs=require("fs");WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance})=>{if(instance.exports.entry(1)!==Number(process.argv[2]))process.exit(1)}).catch(()=>process.exit(1));',
                             args.work/name/route/arm/'out', args.objects+1])
            medians = {arm: {'wall_ms': statistics.median(row['wall_ms'] for row in samples),
                            'instructions': statistics.median(row['instructions'] for row in samples) if use_perf else None}
                       for arm, samples in rows.items()}
            ratios = {key: medians['candidate'][key]/medians['baseline'][key]
                      for key in ['wall_ms', 'instructions'] if medians['baseline'][key] is not None}
            report['cells'].append({'case': name, 'route': route, 'commands': commands,
                                    'cache_env': {arm: envs[arm]['BALD_CACHE'] for arm in arms},
                                    'wall_commands': wall_commands, 'wall_cache_env': {arm: wall_envs[arm]['BALD_CACHE'] for arm in arms},
                                    'samples': rows, 'medians': medians, 'candidate_over_baseline': ratios,
                                    'comparison_sha256': next(iter(hashes)), 'wall_comparison_sha256': next(iter(wall_hashes)),
                                    'output_sha256': {arm: sorted({row['output_sha256'] for row in samples}) for arm, samples in rows.items()},
                                    'wall_output_sha256': {arm: sorted({row['wall_output_sha256'] for row in samples}) for arm, samples in rows.items()}})
            save()
            print(f'{name}/{route}: '+', '.join(f'{key} {value:.4f}x' for key, value in ratios.items()), flush=True)
    report['binary_sha256_after'] = {
        arm: {binary: digest(Path(info['path'])) for binary, info in binaries.items()}
        for arm, binaries in report['binaries'].items()
    }
    if any(report['binary_sha256_after'][arm][binary] != info['sha256']
           for arm, binaries in report['binaries'].items() for binary, info in binaries.items()):
        save()
        raise RuntimeError('a measured binary changed during the run')
    report['input_sha256_after'] = {name: digest(args.work/name) for name in report['input_sha256']}
    if report['input_sha256_after'] != report['input_sha256']:
        save()
        raise RuntimeError('the immutable corpus changed during the run')
    report['completed_utc'] = datetime.now(timezone.utc).isoformat()
    report['median_instruction_limit'] = 1.01 if use_perf else None
    report['failed_instruction_cells'] = [
        {'case': cell['case'], 'route': cell['route'],
         'ratio': cell['candidate_over_baseline']['instructions']}
        for cell in report['cells']
        if use_perf and cell['candidate_over_baseline']['instructions'] > 1.01
    ]
    report['all_instruction_cells_pass'] = not report['failed_instruction_cells'] if use_perf else None
    save()
    if report['failed_instruction_cells']:
        raise SystemExit('median instruction limit exceeded: '+str(report['failed_instruction_cells']))


if __name__ == '__main__':
    main()
