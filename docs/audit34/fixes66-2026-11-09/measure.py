#!/usr/bin/env python3
"""Strict paired instruction controls: BASELINE CANDIDATE OUTDIR [--prepare-only]."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import sys

records = Path(__file__).resolve().parent
root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
prepare = '--prepare-only' in sys.argv[4:]
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
env['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'

def run(command, environment=None):
    p = subprocess.run(list(map(str, command)), cwd=root, env=environment or env,
                       capture_output=True)
    if p.returncode:
        raise RuntimeError(f'{command}\n{p.stdout.decode(errors="replace")}\n{p.stderr.decode(errors="replace")}')
    return p

def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def source(name, text, target, language='assembler', extra=()):
    src = root / f'{name}.{ "s" if language == "assembler" else "m" if language == "objective-c" else "c"}'
    if language == 'assembler' and 'apple' not in target and 'windows' not in target:
        text += '\n.section .note.GNU-stack,"",@progbits\n'
    src.write_text(text)
    obj = root / f'{name}.o'
    run(['clang', '-target', target, '-x', language, *extra, '-c', src, '-o', obj])
    return str(obj)

def file(name, text):
    p = root / name
    p.write_text(text)
    return str(p)

cases = {}
def case(name, driver, arguments, warm=False):
    cases[name] = {'driver': driver, 'arguments': list(arguments), 'warm_cache': warm}

small = source('small', '.text\n.globl _start\n_start: ret\n.data\n.quad 42\n', 'x86_64-linux-gnu')
symbols = source('symbols', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.globl f{i}\n.type f{i},@function\nf{i}: mov ${i}, %eax\nret\n' for i in range(4000)), 'x86_64-linux-gnu')
common64 = source('common64', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.comm common{i},8,8\n' for i in range(1024)), 'x86_64-linux-gnu')
common32 = source('common32', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.comm common{i},8,8\n' for i in range(1024)), 'i386-linux-gnu')
case('elf-small', 'ld', [small])
case('elf-symbols4000', 'ld', [symbols])
case('elf-common64', 'ld', [common64])
case('elf-common32', 'ld', [common32])

unwind_text = '.section .text._start,"ax",@progbits\n.globl _start\n_start: leaq table(%rip), %rax\nret\n'
for i in range(512):
    unwind_text += f'.section .text.f{i},"ax",@progbits\n.globl f{i}\n.type f{i},@function\nf{i}:\n.cfi_startproc\nmov ${i % 16}, %eax\nret\n.cfi_endproc\n.size f{i},.-f{i}\n'
unwind_text += '.data\ntable:\n' + ''.join(f'.quad f{i}\n' for i in range(512))
unwind = source('unwind', unwind_text, 'x86_64-linux-gnu')
case('elf-cfi-partial-nonzero', 'ld', ['-r', unwind])
case('elf-cfi-gnu', 'ld', [unwind, '--eh-frame-hdr'])
case('elf-cfi-gc-gnu', 'ld', [unwind, '--eh-frame-hdr', '--gc-sections'])
case('elf-cfi-lld', 'ld.lld', [unwind, '--eh-frame-hdr'])
case('elf-null-relink', 'ld', [unwind, '--eh-frame-hdr', '--icf=all'], warm=True)
cases['elf-null-relink']['historical_control_name'] = 'elf-icf-reuse (measured null-link shortcut)'
case('elf-icf-proof-reuse', 'ld', [unwind, '--eh-frame-hdr', '--icf=all'], warm=True)
cases['elf-icf-proof-reuse']['force_relink'] = True

parts = source('parts', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.section .part{i},"aw",@progbits\n.quad {i}\n' for i in range(128)), 'x86_64-linux-gnu')
script = file('sections.ld', 'SECTIONS { . = 0x10000; .text : { *(.text*) }\n' + ''.join(
    f'.part{i} : {{ start{i} = .; *(.part{i}) end{i} = .; }}\n' for i in range(128)) + '}\n')
case('elf-script128', 'ld', ['-T', script, parts])
refs = source('nocross', '.text\n.globl _start\n_start: leaq table(%rip), %rax\nret\n.data\ntable:\n' +
              '.quad datum\n' * 4000 + 'datum: .quad 42\n.section .ban,"aw",@progbits\n.quad 1\n', 'x86_64-linux-gnu')
nocross = file('nocross.ld', 'NOCROSSREFS_TO(.ban .text .data)\nSECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } .ban : { *(.ban) } }\n')
case('elf-nocross4000', 'ld', ['-T', nocross, refs])
i386 = source('i386', '.text\n.globl _start\n_start:\n' + 'leal data@GOTOFF(%ebx), %eax\n' * 4000 +
              'ret\n.data\n.globl data\ndata: .long 42\n', 'i386-linux-gnu')
case('elf32-gotoff4000', 'ld', ['-pie', i386])
tls = source('tls', '.text\n.globl _start\n_start:\n' + 'adrp x0, :gottprel:tv\nldr x0, [x0, :gottprel_lo12:tv]\n' * 1024 +
             'ret\n.section .tdata,"awT",@progbits\n.globl tv\ntv: .quad 42\n', 'aarch64-linux-gnu')
case('elf-aarch64-tls1024', 'ld.lld', [tls])

pe_text = '.text\n.globl entry\nentry: ret\n' + ''.join(
    f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n' for i in range(1024))
pe = source('pe', pe_text, 'x86_64-windows-msvc')
base_pe = ['/dll', '/noentry', '/nodefaultlib', '/incremental:no']
case('pe-functions256', 'lld-link', [*base_pe, pe, *[f'/export:f{i}' for i in range(256)]])
case('pe-coff-symtab1024', 'lld-link', [*base_pe, '/debug:dwarf', pe])
case('pe-cfg256', 'lld-link', [*base_pe, '/guard:cf', pe, *[f'/export:f{i}' for i in range(256)]])
commons = source('pecommons', 'int entry(void){return 0;}\n' + ''.join(
    f'long long c{i};\n' for i in range(512)), 'x86_64-windows-msvc', 'c', ['-O1', '-fcommon'])
case('pe-commons512', 'lld-link', [*base_pe, commons, *[f'/export:c{i},DATA' for i in range(512)]])
arm = source('pearm', '.text\n.globl entry\nentry:\n' + 'tbz w0, #0, target\n' * 4000 + 'target: ret\n', 'aarch64-windows-msvc')
case('pe-arm64-short4000', 'lld-link', [*base_pe, arm])

macho = source('macho', '.text\n.globl _get\n_get:\n' + 'movq _f@GOTPCREL(%rip), %rax\n' * 2000 +
               'ret\n.globl _f\n_f: ret\n.subsections_via_symbols\n', 'x86_64-apple-macos11')
case('macho-got2000', 'ld64.lld', ['-dylib', '-arch', 'x86_64', '-platform_version', 'macos', '11', '11', '-no_uuid', macho])
objc_text = ''.join(f'@interface OpenClass{i} @end\n@implementation OpenClass{i} @end\n' for i in range(32))
for arch, target in [('x64', 'x86_64-apple-macos11'), ('arm64', 'arm64-apple-macos11')]:
    objc = source('objc-' + arch, objc_text, target, 'objective-c', ['-fobjc-arc', '-Wno-objc-root-class'])
    case('macho-objc-' + arch, 'ld64.lld', ['-dylib', '-arch', 'x86_64' if arch == 'x64' else arch,
         '-platform_version', 'macos', '11', '11', '-dead_strip', '-undefined', 'dynamic_lookup', '-no_uuid', objc])


# Dense, normally aligned RELR exercises the final-address counting fast path.
relr = source('relr', '.text\n.globl _start\n_start: ret\n.section .data.pointers,"aw",@progbits\n.p2align 3\npointers:\n' +
              '.quad value\n' * 4000 + '.section .data.value,"aw",@progbits\n.p2align 3\nvalue: .quad 42\n', 'x86_64-linux-gnu')
case('elf-relr4000', 'ld.lld', ['-pie', '--pack-dyn-relocs=relr', relr])
# Native members deliberately exercise the same archive expansion boundary as IR.
archive_members = []
for member in range(64):
    text = '.text\n'
    for index in range(member * 64, (member + 1) * 64):
        body = f'call archive_fn{index + 1}\nret\n' if index < 4095 else 'mov $42, %eax\nret\n'
        text += f'.globl archive_fn{index}\n.type archive_fn{index},@function\narchive_fn{index}: {body}'
    archive_members.append(source('native' + str(member), text, 'x86_64-linux-gnu'))
archive = root / 'native.a'
run(['llvm-ar', 'rcsD', archive, *archive_members])
archive_start = source('archive-start', '.text\n.globl _start\n_start: call archive_fn0\nret\n', 'x86_64-linux-gnu')
case('elf-native-archive4096', 'ld', [archive_start, str(archive)])

# These four repaired geometries intentionally differ from baseline bytes.
# Candidate VMA/section semantics and named symbols must match GNU ld 2.44.
def normalized_layout(image):
    data = Path(image).read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
    names_data = data[headers[strings][4]:headers[strings][4] + headers[strings][5]]
    def name(table, offset):
        return table[offset:table.index(0, offset)].decode('ascii')
    sections = []
    for h in headers:
        if h[2] & 2 and h[5]:
            sections.append({'name': name(names_data, h[0]), 'type': h[1], 'flags': h[2], 'address': h[3], 'size': h[5], 'alignment': h[8]})
    symbols = {}
    for h in headers:
        if h[1] != 2:
            continue
        string_header = headers[h[6]]
        table = data[string_header[4]:string_header[4] + string_header[5]]
        for offset in range(h[4], h[4] + h[5], h[9]):
            at, info, other, section, value, size = struct.unpack_from('<IBBHQQ', data, offset)
            key = name(table, at)
            if key in {'_start', 'my', 'slow_fn', 'sym'}:
                symbols[key] = value
    return {'allocated_sections': sections, 'symbols': symbols}

geometries = [
 ('empty-positional', '.text\n.globl _start\n_start: ret\n.data\n.byte 1\n', 'SECTIONS { .foo : { *(.foo) } }', 'positional'),
 ('duplicate-text', '.text\n.globl _start\n_start: ret\n.section .mytext,"ax"\n.globl my\nmy: nop\n.section .myro,"a"\n.byte 1\n.data\n.byte 2\n', 'SECTIONS { .text : { *(.mytext) } }', 'positional'),
 ('ordering-fragment', '.section .text.slow_fn,"ax",@progbits\n.globl slow_fn\nslow_fn: ret\n.section .text._start,"ax",@progbits\n.globl _start\n_start: call slow_fn\n.data\n.long 1\n.bss\n.zero 4\n', '.text : { *(.text.slow_fn) }', 'ordering'),
 ('removed-address', '.text\n.globl _start\n_start: nop\n.section .s0,"a"\n.section .s1,"aw"\n.long 7\n', 'SECTIONS { .text 0x1000 : { *(.text) } .s0 0x5000 : { *(.s0) } sym = .; .s1 . + 0x30 : { *(.s1) } }', 'explicit'),
]
for kind, assembly, script_text, mode in geometries:
    name = 'geometry-' + kind
    obj = source(name, assembly, 'x86_64-linux-gnu')
    script_path = file(name + '.ld', script_text)
    arguments = [obj, script_path] if mode == 'positional' else [f'--section-ordering-file={script_path}', obj] if mode == 'ordering' else ['-T', script_path, obj]
    reference = root / (name + '-reference')
    run(['/usr/bin/ld', *arguments, '-o', reference])
    case(name, 'ld', arguments)
    cases[name]['expected_output_change'] = True
    cases[name]['gnu_reference_layout'] = normalized_layout(reference)
    cases[name]['gnu_reference_version'] = run(['/usr/bin/ld', '--version']).stdout.decode().splitlines()[0]

priority_controls = ['elf-cfi-partial-nonzero', 'elf-symbols4000', 'geometry-ordering-fragment', 'elf-relr4000', 'elf-cfi-gnu', 'elf-cfi-gc-gnu', 'elf-cfi-lld', 'pe-coff-symtab1024']
cases = {name: cases[name] for name in priority_controls + [name for name in cases if name not in priority_controls]}

baseline_receipt = json.loads((records / 'baseline-build-receipt.json').read_text())
bins = {'baseline': Path(sys.argv[1]).resolve()}
assert digest(bins['baseline']) == baseline_receipt['baseline_binary_sha256']
if not prepare:
    bins['candidate'] = Path(sys.argv[2]).resolve()
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready'
    def production_path(name):
        return (name in {'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'}
                or name.startswith('third-party/')
                or '/src/' in name or name.endswith('/Cargo.toml') or name.endswith('/build.rs'))

    def changed_production_paths(tree, commit=None):
        scope = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'crates', 'third-party']
        command = ['git', 'diff', '--name-only', '--no-renames', receipt['baseline_source']]
        if commit:
            command.append(commit)
        names = subprocess.check_output([*command, '--', *scope], cwd=tree, text=True).splitlines()
        if not commit:
            names += subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '--', *scope],
                                             cwd=tree, text=True).splitlines()
        return {name for name in names if production_path(name)}

    def verify_snapshot():
        captured = set(receipt['production_file_sha256'])
        main = Path('/workspace/bald')
        expected = changed_production_paths(main, receipt['qualified_source_commit'])
        assert captured == expected, ('receipt path set differs from qualified Git source',
                                      sorted(expected - captured), sorted(captured - expected))
        for name, sha in receipt['production_file_sha256'].items():
            data = subprocess.check_output(['git', 'show', receipt['qualified_source_commit'] + ':' + name], cwd=main)
            assert hashlib.sha256(data).hexdigest() == sha, ('receipt differs from qualified Git source', name)
        for tree in (Path('/tmp/bald-audit34-baseline'), main):
            actual = changed_production_paths(tree)
            assert actual == expected, ('production path set changed', str(tree),
                                        sorted(actual - expected), sorted(expected - actual))
            for name, sha in receipt['production_file_sha256'].items():
                assert digest(tree / name) == sha, ('candidate source changed', str(tree), name)
    verify_snapshot()

report = {'status': 'preparing' if prepare else 'measuring', 'baseline_source': '28416f0f90c4fc0ff61e7f4faead05b26cd50cf3',
          'harness_sha256': digest(Path(__file__).resolve()), 'pairs': 3, 'strict_instruction_budget_percent': 1.0, 'control_order': list(cases),
          'input_sha256': {p.name: digest(p) for p in root.iterdir() if p.is_file() and p.suffix in {'.o', '.a', '.s', '.c', '.m', '.ld'}},
          'binary_sha256': {name: digest(p) for name, p in bins.items()}, 'baseline_receipt': baseline_receipt, 'cases': {}}
if not prepare:
    report['candidate_receipt'] = receipt
    assert report['binary_sha256']['candidate'] == receipt['candidate_binary_sha256']

def save():
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

def link(name, arm, instrument=None, stats=False):
    spec = cases[name]
    folder = root / arm
    folder.mkdir(exist_ok=True)
    driver = folder / spec['driver']
    if driver.exists() or driver.is_symlink():
        driver.unlink()
    driver.symlink_to(bins[arm])
    image = folder / ('warm-' + name) if spec['warm_cache'] else root / 'image'
    if spec.get('force_relink'):
        image.unlink(missing_ok=True)
    arguments = [f'/out:{image}'] if spec['driver'] == 'lld-link' else ['-o', str(image)]
    environment = env.copy()
    if spec['warm_cache']:
        environment['BALD_CACHE'] = str(folder / ('reuse-cache-' + name))
    command = [str(driver), '--no-fork', '--threads=1', *spec['arguments'], *arguments]
    if stats:
        command.append('--stats')
    if instrument:
        command = [valgrind, '--tool=callgrind', f'--callgrind-out-file={instrument}', *command]
    p = run(command, environment)
    layout_ok = None
    if spec.get('expected_output_change'):
        layout_ok = normalized_layout(image) == spec['gnu_reference_layout']
        if arm == 'candidate':
            assert layout_ok, (name, normalized_layout(image), spec['gnu_reference_layout'])
    return digest(image), (p.stdout + p.stderr).decode(errors='replace'), layout_ok

save()
for name, spec in cases.items():
    if prepare:
        sha, warnings, layout_ok = link(name, 'baseline')
        report['cases'][name] = {**spec, 'baseline_links': True, 'output_sha256': sha, 'warnings': warnings, 'baseline_matches_gnu_reference': layout_ok}
        print(name, 'baseline links', flush=True)
        save()
        continue
    cache_evidence = {}
    if spec['warm_cache']:
        for arm in bins:
            link(name, arm)
            link(name, arm)
            _, stats_text, _ = link(name, arm, stats=True)
            hits = [int(n) for n in re.findall(r'incremental icf-candidates: reused ([0-9]+) groups', stats_text)]
            null_hit = 'bald: null-link:' in stats_text
            assert (hits and max(hits) > 0) if spec.get('force_relink') else null_hit or (hits and max(hits) > 0), (name, arm, 'no required cache proof', stats_text)
            cache_evidence[arm] = {'reported_reused_candidate_groups': hits, 'null_link_reported': null_hit, 'force_relink': bool(spec.get('force_relink')), 'unmeasured_stats_output': stats_text}
            link(name, arm)
            link(name, arm)
    counts = {arm: [] for arm in bins}
    hashes = {arm: [] for arm in bins}
    for pair in range(3):
        for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
            log = root / f'{name}-{pair}-{arm}.cg'
            sha, warnings, layout_ok = link(name, arm, log)
            match = re.search(r'^summary: (\d+)', log.read_text(), re.M)
            assert match, (name, arm, log)
            counts[arm].append(int(match[1]))
            hashes[arm].append(sha)
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    report['cases'][name] = {**spec, 'instructions': counts, 'output_sha256': hashes, 'outputs_equal': equal,
                             'unmeasured_cache_evidence': cache_evidence, 'paired_median_percent': delta, 'pass': delta < 1.0 and (equal or spec.get('expected_output_change', False))}
    print(name, f'{delta:+.6f}%', 'equal' if equal else 'OUTPUT DIFFERENCE', flush=True)
    save()
if prepare:
    report['status'] = 'baseline controls validated; no performance acceptance claim'
else:
    verify_snapshot()
    report['status'] = 'accepted' if all(case['pass'] for case in report['cases'].values()) else 'rejected'
save()
if not prepare:
    assert len(report['cases']) == len(cases) and all(case['pass'] for case in report['cases'].values()), [name for name, case in report['cases'].items() if not case['pass']]
