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

from elf_oracles import elf, metadata_projection, symbol_attrs, tls_projection
from macho_oracles import macho as macho_projection

records = Path(__file__).resolve().parent
root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
run_output = Path(next((arg.split('=', 1)[1] for arg in sys.argv[4:] if arg.startswith('--output=')), str(root / 'open46-integration-results'))).resolve()
run_output.mkdir(parents=True, exist_ok=True)
prepare = '--prepare-only' in sys.argv[4:]
resume = '--resume' in sys.argv[4:]
warm_context_preflight = '--warm-context-preflight' in sys.argv[4:]
assert not (prepare and resume)
assert not (warm_context_preflight and (prepare or resume))
diagnostic_names = [name for arg in sys.argv[4:] if arg.startswith('--only=') for name in arg.split('=', 1)[1].split(',') if name]
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LANG='C', LC_ALL='C', TZ='UTC')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
env['VALGRIND_LIB'] = '/workspace/tooling/valgrind/usr/libexec/valgrind'
coff_timestamps = json.loads((records / 'coff-input-timestamps.json').read_text())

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
        text += '\n.section .note.GNU-stack,"",' + ('%progbits' if target.startswith(('arm', 'thumb')) else '@progbits') + '\n'
    src.write_text(text)
    obj = root / f'{name}.o'
    run(['clang', '-target', target, '-x', language, *extra, '-c', src, '-o', obj])
    if obj.name in coff_timestamps:
        # Retain the exact originally declared input bytes across fixture
        # regeneration: clang otherwise refreshes this unused COFF timestamp.
        data = bytearray(obj.read_bytes())
        assert struct.unpack_from('<H', data)[0] in (0x8664, 0xaa64)
        struct.pack_into('<I', data, 4, coff_timestamps[obj.name])
        obj.write_bytes(data)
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
unwind_gnu = source('unwind-gnu', unwind_text + '.quad __GNU_EH_FRAME_HDR\n', 'x86_64-linux-gnu')
case('elf-cfi-partial-nonzero', 'ld', ['-r', unwind])
case('elf-cfi-gnu', 'ld', [unwind_gnu, '--eh-frame-hdr'])
case('elf-cfi-gc-gnu', 'ld', [unwind_gnu, '--eh-frame-hdr', '--gc-sections'])
case('elf-cfi-lld', 'ld.lld', [unwind, '--eh-frame-hdr'])
case('elf-null-relink', 'ld', [unwind_gnu, '--eh-frame-hdr', '--icf=all'], warm=True)
cases['elf-null-relink']['historical_control_name'] = 'elf-icf-reuse (measured null-link shortcut)'
case('elf-icf-proof-reuse', 'ld', [unwind_gnu, '--eh-frame-hdr', '--icf=all'], warm=True)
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

# New controls declared before candidate comparative measurements.
aarch = source('aarch64-adrp', '.text\n.globl _start\n_start:\n' +
               'adrp x0, datum\nadd x0, x0, :lo12:datum\n' * 2048 +
               'ret\n.data\n.p2align 3\ndatum: .quad 42\n', 'aarch64-linux-gnu')
case('elf-aarch64-adrp2048', 'ld', [aarch])
arm32 = source('arm32-calls', '.syntax unified\n.arch armv7-a\n.arm\n.text\n.globl _start\n_start:\n' +
               'bl target\n' * 2048 + 'bx lr\n.section .text.target,"ax",%progbits\n.globl target\n.type target,%function\ntarget: bx lr\n', 'armv7-linux-gnueabihf')
case('elf-arm32-calls2048', 'ld', [arm32])
rv = source('riscv-calls', '.option norelax\n.text\n.globl _start\n_start:\n' +
            'jal ra, target\n' * 2048 + 'ret\n.section .text.target,"ax",@progbits\n.globl target\n.type target,@function\ntarget: ret\n', 'riscv64-linux-gnu')
case('elf-riscv-jal2048', 'ld.lld', [rv, '--no-relax'])
ppc = source('ppc64-calls', '.abiversion 2\n.text\n.globl _start\n_start:\n' +
             'bl target\nnop\n' * 2048 + 'blr\n.section .text.target,"ax",@progbits\n.globl target\n.type target,@function\ntarget: blr\n', 'powerpc64le-linux-gnu')
case('elf-ppc64-calls2048', 'ld.lld', [ppc])
large_parts = source('large-parts', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.section .part{i},"ax",@progbits\n.globl part{i}\npart{i}: ret\n' for i in range(2048)), 'x86_64-linux-gnu')
large_script = file('large-sections.ld', 'SECTIONS { . = 0x10000; .text : { *(.text*) }\n' + ''.join(
    f'.part{i} : {{ start{i} = .; *(.part{i}) end{i} = .; }}\n' for i in range(2048)) + '}\n')
case('elf-script2048', 'ld', ['-T', large_script, large_parts])
case('elf-unique2048-cached', 'ld', ['--unique=*', large_parts], warm=True)
cases['elf-unique2048-cached']['force_relink'] = True
cases['elf-unique2048-cached']['cache_proof'] = 'cache-enabled-output-deleted'
# Every symbol is defined in a regular archive member; none needs special binding.
excluded_members = []
for member in range(16):
    text = '.text\n'
    for index in range(member * 32, (member + 1) * 32):
        text += f'.globl hidden_fn{index}\n.type hidden_fn{index},@function\nhidden_fn{index}: mov ${index},%eax\nret\n'
    excluded_members.append(source('excluded' + str(member), text, 'x86_64-linux-gnu'))
excluded_archive = root / 'libexcluded.a'
run(['llvm-ar', 'rcsD', excluded_archive, *excluded_members])
case('elf-excluded-archive512', 'ld.lld', ['-shared', '--exclude-libs=libexcluded.a', '--whole-archive', str(excluded_archive), '--no-whole-archive'])
cases['elf-excluded-archive512']['allowed_symbol_attrs'] = ['_DYNAMIC'] + [f'hidden_fn{i}' for i in range(512)]
cases['elf-excluded-archive512']['declared_findings'] = ['A34-LEADS-01', 'A34-SYMVAL-08']
provider = source('provider', '.text\n' + ''.join(
    f'.globl {prefix}{i}\n.type {prefix}{i},@function\n{prefix}{i}: mov ${i},%eax\nret\n.size {prefix}{i},.-{prefix}{i}\n'
    for prefix in ('provided', 'imported') for i in range(512)), 'x86_64-linux-gnu')
provider_so = root / 'libperfprovider.so'
run(['/usr/bin/ld', '-shared', '-soname', 'libperfprovider.so', provider, '-o', provider_so])
# Same input in either order:512 legitimate same-type regular replacements
# plus512 actual imports. This reaches the library-first type-check branch.
consumer = source('consumer', '.text\n.globl consume\n.type consume,@function\nconsume:\n' +
                  ''.join(f'call imported{i}@PLT\n' for i in range(512)) + 'ret\n.size consume,.-consume\n' + ''.join(
    f'.globl provided{i}\n.type provided{i},@function\nprovided{i}: xor %eax,%eax\nret\n.size provided{i},.-provided{i}\n'
    for i in range(512)), 'x86_64-linux-gnu')
case('elf-dso512-object-first', 'ld', ['-shared', '-z', 'defs', consumer, str(provider_so)])
case('elf-dso512-library-first', 'ld', ['-shared', '-z', 'defs', str(provider_so), consumer])
for name in ('elf-dso512-object-first', 'elf-dso512-library-first'):
    cases[name]['same_type_warning_must_be_absent'] = True
ie32 = source('i386-ie', '.text\n.globl get_ie\n.type get_ie,@function\nget_ie:\n' +
              'movl tv@GOTTPOFF(%ebx), %eax\n' * 1024 + 'ret\n.section .tdata,"awT",@progbits\n.globl tv\n.type tv,@tls_object\ntv: .long 42\n', 'i386-linux-gnu')
case('elf-i386-shared-ie1024', 'ld', ['-shared', ie32])

priority_controls = ['elf-cfi-partial-nonzero', 'elf-symbols4000', 'geometry-ordering-fragment', 'elf-relr4000', 'elf-cfi-gnu', 'elf-cfi-gc-gnu', 'elf-cfi-lld', 'pe-coff-symtab1024']
cases = {name: cases[name] for name in priority_controls + [name for name in cases if name not in priority_controls]}

# Reference oracles are constructed before any comparative measurements.
lld23 = Path('/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld')
for name, spec in cases.items():
    if spec['driver'] == 'lld-link':
        continue
    if spec['driver'] == 'ld64.lld':
        if not name.startswith('macho-objc-'):
            continue
        reference = root / (name + '-reference')
        run([lld23, '-flavor', 'darwin', *spec['arguments'], '-o', reference])
        spec['correctness_oracle'] = 'macho-section-order'
        spec['reference_section_order'] = macho_projection(reference)['section_order']
        spec['oracle_findings'] = ['A34-SCALE-03']
    elif name == 'elf-aarch64-tls1024':
        reference = root / (name + '-reference')
        run([lld23, '-flavor', 'gnu', *spec['arguments'], '-o', reference])
        spec['correctness_oracle'] = 'lld-tls-dead-got'
        spec['reference_tls_projection'] = tls_projection(reference)
        assert spec['reference_tls_projection']['got_sections'] == []
        spec['oracle_findings'] = ['A34-TLSLAYOUT-05']
    elif name not in ('elf-aarch64-adrp2048', 'elf-arm32-calls2048') and not spec.get('expected_output_change'):
        reference = root / (name + '-reference')
        arguments = [arg for arg in spec['arguments'] if not arg.startswith('--icf=')]
        if spec['driver'] == 'ld.lld':
            program = [lld23, '-flavor', 'gnu']
        else:
            program = ['/usr/bin/ld']
            objects = [Path(arg) for arg in arguments if str(arg).endswith('.o')]
            if objects and struct.unpack_from('<H', objects[0].read_bytes(), 18)[0] == 3:
                program += ['-m', 'elf_i386']
        run([*program, *arguments, '-o', reference])
        names = spec.get('allowed_symbol_attrs', ['_DYNAMIC', '_GLOBAL_OFFSET_TABLE_'])
        attrs = symbol_attrs(reference, names)
        if attrs:
            spec['correctness_oracle'] = 'elf-symbol-metadata'
            spec['allowed_symbol_attrs'] = sorted(attrs)
            spec['reference_symbol_attrs'] = attrs
            spec['oracle_findings'] = spec.get('declared_findings', ['A34-SYMVAL-07', 'A34-SYMVAL-08'])
    if spec.get('correctness_oracle'):
        spec['oracle_reference_sha256'] = digest(reference)
        spec['oracle_reference_tool'] = 'LLD23.1.1' if spec['driver'] == 'ld.lld' or spec['driver'] == 'ld64.lld' else 'GNU ld2.44'

# Diagnostic filtering happens after preparing all unchanged fixtures/oracles.
# A successful subset can never claim full performance acceptance.
full_control_order = list(cases)
if warm_context_preflight:
    warm_names = [name for name, spec in cases.items() if spec['warm_cache']]
    assert set(warm_names) == {'elf-null-relink', 'elf-icf-proof-reuse', 'elf-unique2048-cached'}
    assert not diagnostic_names or set(diagnostic_names) == set(warm_names)
    diagnostic_names = warm_names
if diagnostic_names:
    assert set(diagnostic_names).issubset(cases), ('unknown diagnostic controls', diagnostic_names)
    cases = {name: spec for name, spec in cases.items() if name in diagnostic_names}

baseline_receipt = json.loads((records / 'baseline-build-receipt.json').read_text())
bins = {'baseline': Path(sys.argv[1]).resolve()}
assert digest(bins['baseline']) == baseline_receipt['baseline_binary_sha256']
if not prepare:
    bins['candidate'] = Path(sys.argv[2]).resolve()
    receipt = json.loads((records / 'candidate-build-receipt.json').read_text())
    assert receipt['candidate_build_status'] == 'ready'
    def production_path(name):
        # Preserve the old scope and cover custom package build resources too.
        return (name in {'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'build.rs'}
                or name.startswith(('.cargo/', 'third-party/'))
                or '/src/' in name or name.endswith('/Cargo.toml') or name.endswith('/build.rs')
                or name.startswith('crates/')
                and not any(part in {'tests', 'benches', 'examples'} for part in name.split('/')[2:]))

    def changed_production_paths(tree, commit=None):
        scope = ['.']  # Do not hide root .cargo or nonstandard build inputs.
        command = ['git', 'diff', '--name-only', '--no-renames', receipt['baseline_source']]
        if commit:
            command.append(commit)
        names = subprocess.check_output([*command, '--', *scope], cwd=tree, text=True).splitlines()
        if not commit:
            names += subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '--', *scope],
                                             cwd=tree, text=True).splitlines()
        return {name for name in names if production_path(name)}

    def verify_snapshot():
        if extension := receipt.get('baseline_build_inputs_extension'):
            assert digest(Path(extension['path'])) == extension['sha256'], 'baseline build-input extension changed'
        records_path = Path('/workspace/bald/docs/audit34/open46-2026-11-11/integration-96ad-2026-11-11')
        assert digest(records_path / 'baseline-build-receipt.json') == receipt['baseline_receipt_sha256']
        plan = json.loads((records_path / 'performance-plan.json').read_text())
        assert all(digest(records_path / name) == value for name, value in plan['helper_sha256'].items()), 'frozen helper changed'
        assert all(digest(records_path / name) == value for name, value in plan.get('metadata_sha256', {}).items()), 'frozen metadata changed'
        baseline = json.loads((records_path / 'baseline-build-receipt.json').read_text())
        baseline_tree = Path(baseline['baseline_worktree'])
        assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=baseline_tree, text=True).strip() == baseline['baseline_source'], 'fixed baseline source HEAD changed'
        assert not changed_production_paths(baseline_tree), 'fixed baseline production source changed'
        assert all(digest(baseline_tree / name) == value for name, value in baseline['baseline_production_file_sha256'].items()), 'fixed baseline source bytes changed'
        full = dict(baseline['baseline_production_file_sha256'])
        for name, digest_value in receipt['production_file_sha256'].items():
            if digest_value is None:
                full.pop(name, None)
            else:
                full[name] = digest_value
        for tree in (Path(receipt['candidate_worktree']), Path('/workspace/bald')):
            tracked = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', receipt['qualified_source_commit']], cwd=tree, text=True).splitlines()
            assert set(full) == {name for name in tracked if production_path(name)}, 'full production path set differs'
            assert all(digest(tree / name) == value for name, value in full.items()), ('full production source changed', str(tree))
        captured = set(receipt['production_file_sha256'])
        main = Path('/workspace/bald')
        expected = changed_production_paths(main, receipt['qualified_source_commit'])
        assert captured == expected, ('receipt path set differs from qualified Git source',
                                      sorted(expected - captured), sorted(captured - expected))
        for name, sha in receipt['production_file_sha256'].items():
            if sha is None:
                assert not subprocess.run(['git', 'cat-file', '-e', receipt['qualified_source_commit'] + ':' + name],
                                          cwd=main, capture_output=True).returncode == 0, ('deleted path exists in Git', name)
            else:
                data = subprocess.check_output(['git', 'show', receipt['qualified_source_commit'] + ':' + name], cwd=main)
                assert hashlib.sha256(data).hexdigest() == sha, ('receipt differs from qualified Git source', name)
        for tree in (Path(receipt['candidate_worktree']), main):
            assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=tree, text=True).strip() == receipt['qualified_source_commit'], ('source HEAD changed', str(tree))
            actual = changed_production_paths(tree)
            assert actual == expected, ('production path set changed', str(tree),
                                        sorted(actual - expected), sorted(expected - actual))
            for name, sha in receipt['production_file_sha256'].items():
                assert not (tree / name).exists() if sha is None else digest(tree / name) == sha, ('candidate source changed', str(tree), name)
    verify_snapshot()

report = {'status': 'preparing' if prepare else 'measuring', 'baseline_source': baseline_receipt['baseline_source'],
          'harness_sha256': digest(Path(__file__).resolve()), 'oracle_helper_sha256': {name: digest(records / name) for name in ('elf_oracles.py', 'macho_oracles.py')}, 'fixture_metadata_sha256': {'coff-input-timestamps.json': digest(records / 'coff-input-timestamps.json')}, 'pairs': 3, 'strict_instruction_budget_percent': 1.0, 'control_order': list(cases),
          'full_control_order': full_control_order, 'diagnostic_selection': diagnostic_names,
          'input_sha256': {p.name: digest(p) for p in root.iterdir() if p.is_file() and p.suffix in {'.o', '.a', '.so', '.s', '.c', '.m', '.ld'}},
          'binary_sha256': {name: digest(p) for name, p in bins.items()}, 'baseline_receipt': baseline_receipt, 'cases': {}}
frozen_plan = json.loads((records / 'performance-plan.json').read_text())
assert report['input_sha256'] == frozen_plan['main38_input_sha256'], 'frozen workload inputs changed'
if not prepare:
    report['candidate_receipt'] = receipt
    assert report['binary_sha256']['candidate'] == receipt['candidate_binary_sha256']

if resume:
    prior = json.loads((run_output / 'report.json').read_text())
    for field in ('baseline_source', 'pairs', 'strict_instruction_budget_percent', 'control_order',
                  'input_sha256', 'binary_sha256', 'baseline_receipt', 'candidate_receipt',
                  'oracle_helper_sha256', 'fixture_metadata_sha256'):
        assert prior[field] == report[field], ('resume identity mismatch', field)
    assert set(prior['cases']).issubset(cases)
    old_harness = prior['harness_sha256']
    for result in prior['cases'].values():
        result['measurement_harness_sha256'] = result.get('measurement_harness_sha256', old_harness)
    prior.setdefault('resume_history', []).append({'completed_controls_retained': len(prior['cases']),
        'previous_harness_sha256': old_harness, 'resumed_harness_sha256': report['harness_sha256'],
        'reason': 'Unmeasured warm-cache proof corrected file/directory API assumption. No workload, input, binary, threshold, pair or oracle changes.'})
    prior['harness_sha256'] = report['harness_sha256']
    prior['status'] = 'measuring; resumed identical source/binaries/inputs after unmeasured cache-proof support fix'
    report = prior

def save():
    (run_output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

last_semantics = {}
last_fresh_icf = {}
last_zero_profiles = {}
def fresh_icf_projection(image):
    # Folded aliases need not survive .symtab. Their original table fixups
    # remain observable:512 input references must select16 distinct bodies.
    parsed = elf(image)
    wanted = {f'f{index}' for index in range(16)}
    symbols = {symbol['name']: {key: symbol[key] for key in ('value', 'section', 'type', 'bind', 'size')}
               for symbol in parsed['symbols']
               if symbol['table'] == '.symtab' and symbol['name'] in wanted}
    assert set(symbols) == wanted, ('fresh ICF oracle missing canonical symbols', image, symbols)
    assert all(symbol['section'] == '.text' and symbol['type'] == 2 and symbol['bind'] == 1
               and symbol['size'] > 0 and symbol['value'] > 0 for symbol in symbols.values()), (image, symbols)
    assert len({symbol['value'] for symbol in symbols.values()}) == 16, ('different bodies incorrectly folded', image, symbols)
    tables = [symbol for symbol in parsed['symbols'] if symbol['table'] == '.symtab' and symbol['name'] == 'table']
    assert len(tables) == 1, ('missing/ambiguous original pointer table', image, tables)
    table = tables[0]  # Plain assembly label: deliberately NOTYPE and size0.
    sections = [section for section in parsed['sections'] if section['name'] == table['section']]
    assert len(sections) == 1
    section = sections[0]
    data = bytes.fromhex(section['data'])
    word_size = 8 if parsed['header']['class'] == 2 else 4
    byte_order = 'little' if parsed['header']['endian'] == '<' else 'big'
    offset = table['value'] - section['address']
    assert offset >= 0 and offset + 512 * word_size <= len(data), ('pointer table exceeds file data', image)
    values = [int.from_bytes(data[offset + index * word_size:offset + (index + 1) * word_size], byte_order)
              for index in range(512)]
    assert all(value == symbols[f'f{index % 16}']['value'] for index, value in enumerate(values)), ('fresh ICF table fixup mismatch', image)
    return {'canonical_functions': symbols,
            'table': {'section': table['section'], 'address': table['value'], 'offset_in_file_data': offset,
                      'file_data_bytes': len(data), 'word_size': word_size, 'entry_count': 512,
                      'byte_count': 512 * word_size, 'values': values}}

def link(name, arm, instrument=None, stats=False, zero_profile=None):
    assert not (instrument and zero_profile)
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
    elif zero_profile:
        zero_profile = Path(zero_profile)
        assert not zero_profile.exists(), 'Preserve every zero-collection warm-context trace.'
        command = [valgrind, '--tool=callgrind', '--collect-atstart=no', '--trace-children=no',
                   f'--callgrind-out-file={zero_profile}', *command]
    p = run(command, environment)
    if zero_profile:
        text = zero_profile.read_text()
        events = re.search(r'^events:\s*(.+)$', text, re.M)
        summary = re.search(r'^summary:\s*(\d+)\s*$', text, re.M)
        assert events and events[1].split() == ['Ir'] and summary and int(summary[1]) == 0
        last_zero_profiles[(name, arm)] = dict(path=str(zero_profile), sha256=digest(zero_profile),
                                               summary_ir=0, command=command)
    if spec.get('same_type_warning_must_be_absent'):
        assert b'type of symbol' not in p.stderr, (name, arm, 'spurious same-type warning', p.stderr)
    layout_ok = None
    if spec.get('expected_output_change'):
        layout_ok = normalized_layout(image) == spec['gnu_reference_layout']
        if arm == 'candidate':
            assert layout_ok, (name, normalized_layout(image), spec['gnu_reference_layout'])
    oracle = spec.get('correctness_oracle')
    semantic = None
    oracle_ok = None
    if oracle == 'elf-symbol-metadata':
        semantic = metadata_projection(image, spec['allowed_symbol_attrs'])
        oracle_ok = symbol_attrs(image, spec['allowed_symbol_attrs']) == spec['reference_symbol_attrs']
    elif oracle == 'lld-tls-dead-got':
        semantic = tls_projection(image)
        oracle_ok = semantic == spec['reference_tls_projection']
    elif oracle == 'macho-section-order':
        semantic = macho_projection(image)
        oracle_ok = semantic.pop('section_order') == spec['reference_section_order']
    if arm == 'candidate' and oracle:
        assert oracle_ok, (name, arm, oracle, 'reference oracle failed')
    last_semantics[(name, arm)] = (semantic, oracle_ok)
    if name == 'elf-icf-proof-reuse':
        last_fresh_icf[(name, arm)] = fresh_icf_projection(image)
    snapshots = run_output / (arm + '-images')
    snapshots.mkdir(exist_ok=True)
    shutil.copy2(image, snapshots / name)
    return digest(image), (p.stdout + p.stderr).decode(errors='replace'), layout_ok

def warm_profile_path(name, arm, label):
    folder = run_output / 'warm-context'
    folder.mkdir(exist_ok=True)
    # Deliberately not *.cg: the inherited gate still counts exactly258
    # collected traces, independently of these zero-collection preparations.
    return folder / f'{name}-{arm}-{label}.warm-callgrind'

def warm_stats_proof(name, arm, label):
    spec = cases[name]
    _, stats_text, _ = link(name, arm, stats=True,
                           zero_profile=warm_profile_path(name, arm, label))
    hits = [int(n) for n in re.findall(r'incremental icf-candidates: reused ([0-9]+) groups', stats_text)]
    null_hit = 'bald: null-link:' in stats_text
    if spec.get('cache_proof') == 'cache-enabled-output-deleted':
        cache_file = root / arm / ('reuse-cache-' + name)
        assert not null_hit and cache_file.is_file() and cache_file.stat().st_size > 0
    elif name == 'elf-icf-proof-reuse':
        cache_file = root / arm / ('reuse-cache-' + name)
        assert spec.get('force_relink') and not null_hit
        assert cache_file.is_file() and cache_file.stat().st_size > 0
        assert all(value == 0 for value in hits)
        assert (name, arm) in last_fresh_icf
    else:
        assert null_hit or (hits and max(hits) > 0), (name, arm, 'profiled-context cache proof missing', stats_text)
    evidence = {'reported_reused_candidate_groups': hits, 'null_link_reported': null_hit,
                'force_relink': bool(spec.get('force_relink')), 'unmeasured_stats_output': stats_text,
                'zero_collection_profile': dict(last_zero_profiles[(name, arm)]),
                'protocol': 'same Valgrind wrapper and client environment, collect-atstart=no'}
    if name == 'elf-null-relink':
        assert null_hit, 'This control must prove NULL, rather than another kind of cache reuse.'
    if name == 'elf-icf-proof-reuse':
        evidence.update(icf_policy='Fresh full-link folding; upstream a7f3ff84fd removed ICF reuse',
                        reported_reused_candidates_total=sum(hits),
                        fresh_icf_projection=last_fresh_icf[(name, arm)])
    return evidence

def warm_case(name, arm, label):
    traces = []
    for index in range(2):
        link(name, arm, zero_profile=warm_profile_path(name, arm, f'{label}-before{index}'))
        traces.append(dict(last_zero_profiles[(name, arm)]))
    evidence = warm_stats_proof(name, arm, f'{label}-stats')
    traces.append(evidence['zero_collection_profile'])
    for index in range(2):
        link(name, arm, zero_profile=warm_profile_path(name, arm, f'{label}-after{index}'))
        traces.append(dict(last_zero_profiles[(name, arm)]))
    evidence['zero_collection_warmups'] = traces
    return evidence

def null_path_witness(name, arm):
    assert name == 'elf-null-relink'
    image = root / arm / ('warm-' + name)
    cache_file = root / arm / ('reuse-cache-' + name)
    stat = image.stat()
    with cache_file.open('rb') as stream:
        header = stream.read(216)
    # Fixed cache protocol of both qualified sources; only observe these
    # fields. Neither cache contents nor output bytes are changed here.
    assert len(header) == 216 and header[:8] == b'BALDHCE\0'
    generation = header[44:60].hex()
    assert int(generation, 16) != 0
    return {'image_device': stat.st_dev, 'image_inode': stat.st_ino, 'image_size': stat.st_size,
            'image_sha256': digest(image), 'mtime_ns': stat.st_mtime_ns, 'ctime_ns': stat.st_ctime_ns,
            'cache_args_hash': struct.unpack_from('<Q', header, 32)[0],
            'cache_full_record_generation': generation,
            'cache_code_root': header[200:216].hex(), 'cache_recent_fast_relink': bool(header[102])}

def verify_null_path(before, after):
    # A real NULL commit touches output times. A full re-recording gets a
    # fresh generation even if a same-byte output-retain optimization exists.
    stable = ['image_device', 'image_inode', 'image_size', 'image_sha256',
              'cache_args_hash', 'cache_full_record_generation', 'cache_code_root']
    assert all(before[key] == after[key] for key in stable), (before, after)
    assert after['cache_recent_fast_relink']
    return {'before': before, 'after': after, 'same_output_and_cache_generation': True,
            'actual_null_path': True, 'output_time_changes_permitted': True}

save()
if warm_context_preflight:
    for name in cases:
        arms = {}
        for arm in bins:
            verify_snapshot()
            assert all(digest(binary) == report['binary_sha256'][label] for label, binary in bins.items())
            evidence = warm_case(name, arm, 'preflight')
            before = null_path_witness(name, arm) if name == 'elf-null-relink' else None
            output_sha, _, _ = link(name, arm, zero_profile=warm_profile_path(name, arm, 'preflight-client-probe'))
            evidence['unchanged_client_argv_probe'] = dict(last_zero_profiles[(name, arm)])
            evidence['output_sha256'] = output_sha
            if before:
                evidence['null_path_witness'] = verify_null_path(before, null_path_witness(name, arm))
            arms[arm] = evidence
        report['cases'][name] = arms
        save()
    verify_snapshot()
    assert all(digest(binary) == report['binary_sha256'][label] for label, binary in bins.items())
    report.update(status='profiled warm context validated; zero collected instructions',
                  warm_control_count=3, arms_per_control=2, collected_instructions=0,
                  source_and_binary_guards_verified=True,
                  measured_client_argv_unchanged=True)
    save()
    print(report['status'], flush=True)
    raise SystemExit(0)
for name, spec in cases.items():
    if resume and name in report['cases']:
        continue
    if prepare:
        sha, warnings, layout_ok = link(name, 'baseline')
        semantic, oracle_ok = last_semantics[(name, 'baseline')]
        report['cases'][name] = {**spec, 'baseline_links': True, 'output_sha256': sha, 'warnings': warnings,
                                 'baseline_matches_gnu_reference': layout_ok,
                                 'baseline_projection_sha256': hashlib.sha256(json.dumps(semantic, sort_keys=True).encode()).hexdigest() if semantic is not None else None,
                                 'baseline_matches_declared_reference': oracle_ok}
        print(name, 'baseline links', flush=True)
        save()
        continue
    cache_evidence = {}
    if spec['warm_cache']:
        for arm in bins:
            cache_evidence[arm] = warm_case(name, arm, 'initial')
            cache_evidence[arm]['measured_arm_preconditions'] = []
            cache_evidence[arm]['measured_null_path_witnesses'] = []
    counts = {arm: [] for arm in bins}
    hashes = {arm: [] for arm in bins}
    semantic_hashes = {arm: [] for arm in bins}
    oracle_checks = {arm: [] for arm in bins}
    fresh_icf_folding_proofs = {arm: [] for arm in bins}
    for pair in range(3):
        for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
            log = run_output / f'{name}-{pair}-{arm}.cg'
            assert not log.exists(), 'Keep all previous measurement attempts.'
            if spec['warm_cache']:
                cache_evidence[arm]['measured_arm_preconditions'].append(
                    warm_stats_proof(name, arm, f'pair{pair}-precondition'))
            before_null = null_path_witness(name, arm) if name == 'elf-null-relink' else None
            sha, warnings, layout_ok = link(name, arm, log)
            if before_null:
                cache_evidence[arm]['measured_null_path_witnesses'].append(
                    verify_null_path(before_null, null_path_witness(name, arm)))
            match = re.search(r'^summary: (\d+)', log.read_text(), re.M)
            assert match, (name, arm, log)
            counts[arm].append(int(match[1]))
            hashes[arm].append(sha)
            semantic, oracle_ok = last_semantics[(name, arm)]
            semantic_hashes[arm].append(hashlib.sha256(json.dumps(semantic, sort_keys=True).encode()).hexdigest() if semantic is not None else None)
            oracle_checks[arm].append(oracle_ok)
            if name == 'elf-icf-proof-reuse':
                fresh_icf_folding_proofs[arm].append(last_fresh_icf[(name, arm)])
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    oracle = spec.get('correctness_oracle')
    semantic_equal = len(set(semantic_hashes['baseline'] + semantic_hashes['candidate'])) == 1 if oracle else None
    oracle_pass = all(oracle_checks['candidate']) if oracle else False
    if oracle in ('elf-symbol-metadata', 'macho-section-order'):
        oracle_pass = oracle_pass and semantic_equal
    # Every inherited workload is corrected in the new baseline; retain independent
    # geometry/metadata oracles and now also require strict bytes for all38.
    correctness = equal
    if oracle:
        correctness = correctness and oracle_pass
    report['cases'][name] = {**spec, 'measurement_harness_sha256': report['harness_sha256'], 'instructions': counts, 'output_sha256': hashes, 'outputs_equal': equal,
                             'semantic_projection_sha256': semantic_hashes, 'semantic_projections_equal': semantic_equal,
                             'candidate_reference_checks': oracle_checks['candidate'],
                             'fresh_icf_folding_proofs': fresh_icf_folding_proofs,
                             'unmeasured_cache_evidence': cache_evidence, 'paired_median_percent': delta, 'pass': delta < 1.0 and correctness}
    print(name, f'{delta:+.6f}%', 'equal' if equal else 'OUTPUT DIFFERENCE', flush=True)
    save()
if prepare:
    report['status'] = 'baseline controls validated; no performance acceptance claim'
else:
    verify_snapshot()
    passed = all(case['pass'] for case in report['cases'].values())
    report['status'] = ('diagnostic-passed' if passed else 'diagnostic-rejected') if diagnostic_names else ('accepted' if passed else 'rejected')
save()
if not prepare:
    assert len(report['cases']) == len(cases) and all(case['pass'] for case in report['cases'].values()), [name for name, case in report['cases'].items() if not case['pass']]
