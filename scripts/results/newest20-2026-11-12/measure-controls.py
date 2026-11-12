#!/usr/bin/env python3
"""Compare optimized linker binaries using unchanged, generated control workloads.

Run after sourcing /workspace/.bald-tools/env.sh. Output directories must be new.
Every control requires byte equality (except a declared .idata permission fix),
structural validation, and three paired
Callgrind parent-process instruction measurements with a strict <1% increase.
This is focused control coverage, not the historical complete 45-control suite.
"""
import argparse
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
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('baseline', type=Path)
p.add_argument('candidate', type=Path)
p.add_argument('output', type=Path)
p.add_argument('--prepare-only', action='store_true')
p.add_argument('--baseline-source', help='Source commit recorded by build receipt')
p.add_argument('--candidate-source', help='Source commit recorded by build receipt')
p.add_argument('--only', help='Comma-separated control names')
a = p.parse_args()
root = a.output.resolve()
assert not root.exists(), 'Use a fresh evidence directory; retain earlier attempts.'
root.mkdir(parents=True)
shutil.copyfile(Path(__file__), root / 'measurement-harness.py')
bins = dict(baseline=a.baseline.resolve(), candidate=a.candidate.resolve())
sha = lambda f: hashlib.sha256(Path(f).read_bytes()).hexdigest()
identity = {k: dict(path=str(v), sha256=sha(v)) for k, v in bins.items()}
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', LC_ALL='C', TZ='UTC')
valgrind = shutil.which('valgrind') or '/workspace/.bald-tools/valgrind/usr/bin/valgrind'
if '/workspace/.bald-tools/valgrind/' in valgrind:
    env['VALGRIND_LIB'] = '/workspace/.bald-tools/valgrind/usr/libexec/valgrind'

def run(cmd):
    r = subprocess.run(list(map(str, cmd)), cwd=root, env=env, capture_output=True, timeout=600)
    assert r.returncode == 0, (list(map(str, cmd)), r.returncode, r.stdout.decode(errors='replace'), r.stderr.decode(errors='replace'))
    return r

def obj(name, text, target='x86_64-linux-gnu', lang='assembler', flags=()):
    src = root / (name + ('.s' if lang == 'assembler' else '.c'))
    if lang == 'assembler' and target.endswith('linux-gnu'):
        text += '\n.section .note.GNU-stack,"",@progbits\n'
    src.write_text(text)
    out = root / (name + '.o')
    run(['clang', '-target', target, '-x', lang, *flags, '-c', src, '-o', out])
    return str(out)

cases = {}
def case(name, driver, args, runtime=False):
    cases[name] = dict(driver=driver, arguments=list(args), runtime=runtime)

small = obj('small', '.text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n.data\n.quad 42\n')
case('elf-small-gnu', 'ld', [small], True)
case('elf-small-lld', 'ld.lld', [small], True)
case('elf-warm-static', 'ld', ['-static', small], True)
cases['elf-warm-static']['warm_cache'] = True
symbols = obj('symbols', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\n.type f{i},@function\nf{i}: mov ${i},%eax\nret\n' for i in range(4000)))
case('elf-symbols4000', 'ld', [symbols])
case('elf-partial-symbols4000', 'ld.lld', ['-r', symbols])
cases['elf-partial-symbols4000']['expected_global_symbol_order_change'] = ['_start', *[f'f{i}' for i in range(4000)]]
parts = obj('parts', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.section .part{i},"aw",@progbits\n.quad {i}\n' for i in range(256)))
script = root / 'parts.ld'
script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) }\n' + ''.join(f'.part{i} : {{ start{i} = .; *(.part{i}) end{i} = .; }}\n' for i in range(256)) + '}\n')
case('elf-script256', 'ld', ['-T', str(script), parts])
case('elf-unique256', 'ld', ['--unique=*', parts])
insertobj = obj('insert', '.data\n.quad 7\n.section .insert,"aw",@progbits\n.quad 42\n')
insert_script = root / 'insert.ld'
insert_script.write_text('SECTIONS { .insert : { KEEP(*(.insert)) } } INSERT AFTER .data;\n')
case('elf-insert256', 'ld', ['-T', str(insert_script), parts, insertobj])
case('elf-cached-layout256', 'ld', ['-static', parts])
cases['elf-cached-layout256'].update(warm_cache=True, force_relink=True)
got = obj('got', '.text\n.globl _start\n_start:\n' + 'adrp x0, :got:value\nldr x0, [x0,:got_lo12:value]\n' * 1024 + 'ret\n.data\n.globl value\nvalue: .quad 42\n', 'aarch64-linux-gnu')
case('elf-aarch64-got1024', 'ld.lld', [got])
ppc = obj('ppc', '.abiversion 2\n.text\n.globl _start\n_start:\n' + 'bl target\nnop\n' * 1024 + 'blr\n.globl target\ntarget: blr\n', 'powerpc64le-linux-gnu')
case('elf-ppc64-calls1024', 'ld.lld', [ppc])
pe = obj('pe', '.text\n.globl entry\nentry: ret\n' + ''.join(f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: ret\n' for i in range(512)), 'x86_64-windows-msvc')
basepe = ['/dll', '/noentry', '/nodefaultlib', '/incremental:no', '/timestamp:0']
case('pe-exports512', 'lld-link', [*basepe, pe, *[f'/export:f{i}' for i in range(512)]])
case('pe-symbols512', 'lld-link', [*basepe, '/debug:dwarf', pe])
pemembers = [obj(f'pe-member{i}', f'int value{i}(void) {{ return {i}; }}\n', 'x86_64-windows-msvc', 'c', ['-O2']) for i in range(32)]
pea = root / 'pe.lib'
run(['llvm-ar', 'rcsD', pea, *pemembers])
case('pe-archive32', 'lld-link', [*basepe, *[f'/export:value{i}' for i in range(32)], str(pea)])
# GNU's no-import ordinary path with many input sections catches unintended
# all-section scans introduced solely for delay-import handling.
gnusections = obj('gnu-sections4000', '.text\n.globl entry\nentry: ret\n' + ''.join(f'.section .text$ordinary{i},"xr"\n.globl ordinary{i}\nordinary{i}: ret\n' for i in range(4000)), 'x86_64-windows-gnu')
case('gnu-pe-sections4000-no-imports', 'ld', ['-m', 'i386pep', '-e', 'entry', '--no-insert-timestamp', gnusections])
cases['gnu-pe-sections4000-no-imports'].update(expected_idata_permission_change=True, expected_import_names=[])
# GNU explicit IAT data imports exercise the enabled provider scan beside many
# ordinary symbols. Automatic public-name imports are broken on the fixed
# baseline; the rejected direct preflight is retained separately.
for count in (1, 128):
    defs = root / f'gnu-import{count}.def'
    defs.write_text('LIBRARY sample.dll\nEXPORTS\n' + ''.join(f'value{i} DATA\n' for i in range(count)))
    lib = root / f'gnu-import{count}.a'
    run(['llvm-dlltool', '-m', 'i386:x86-64', '-d', defs, '-l', lib])
    imports = obj(f'gnu-import{count}', '.text\n.globl entry\nentry:\n' + ''.join(f'movq __imp_value{i}(%rip),%rax\nmovl (%rax),%eax\n' for i in range(count)) + 'ret\n' + ''.join(f'.globl ordinary{i}\nordinary{i}: ret\n' for i in range(4000)), 'x86_64-windows-gnu')
    name = f'gnu-pe-symbols4000-data-imports{count}'
    case(name, 'ld', ['-m', 'i386pep', '-e', 'entry', '--no-insert-timestamp', imports, str(lib)])
    cases[name].update(expected_idata_permission_change=True, expected_import_names=[f'value{i}' for i in range(count)])
w = obj('wasm', 'int value(void) { return 42; }\n', 'wasm32-unknown-unknown', 'c', ['-O2'])
case('wasm-native', 'wasm-ld', ['--no-entry', '--export=value', w])
cases['wasm-native']['expected_exports'] = {'value':42}
wbc = obj('wasm-lto', 'int value(void) { return 42; }\n', 'wasm32-unknown-unknown', 'c', ['-O2', '-flto'])
case('wasm-lto', 'wasm-ld', ['--no-entry', '--export=value', wbc])
cases['wasm-lto']['expected_exports'] = {'value':42}
wmembers = [obj(f'wasm-member{i}', f'int value{i}(void) {{ return {i}; }}\n', 'wasm32-unknown-unknown', 'c', ['-O2']) for i in range(32)]
wa = root / 'wasm.a'
run(['llvm-ar', 'rcsD', wa, *wmembers])
case('wasm-archive32', 'wasm-ld', ['--no-entry', *[f'--export=value{i}' for i in range(32)], str(wa)])
cases['wasm-archive32']['expected_exports'] = {f'value{i}':i for i in range(32)}
common = obj('commons', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.comm common{i},8,8\n' for i in range(1024)))
case('elf-commons1024', 'ld', [common])
report = dict(status='preparing', source_commits=dict(baseline=a.baseline_source, candidate=a.candidate_source), harness_sha256=sha(__file__), tools=dict(clang=run(['clang','--version']).stdout.decode().splitlines()[0], valgrind=run([valgrind,'--version']).stdout.decode().strip()), binary=identity, policy=dict(pairs=['AB','BA','AB'], instruction_increase_limit_percent=1, strict_less_than=True, parent_instructions_only=True, runtime_threads=1, caches='disabled except two explicit warm controls', focused_controls=True), cases={}, input_sha256={f.name:sha(f) for f in root.iterdir() if f.is_file()})
if a.only:
    selected = a.only.split(',')
    assert set(selected) <= cases.keys()
    cases = {k:v for k,v in cases.items() if k in selected}
report['controls'] = cases
result_path = root / 'results.json'
def save():
    result_path.write_text(json.dumps(report, indent=2) + '\n')
save()
if a.prepare_only:
    report['status'] = 'prepared-only'
    save()
    raise SystemExit(0)

report['status'] = 'measuring'
save()
def failure(kind, value, trace):
    report['status'] = 'failed'
    report['failure'] = dict(type=kind.__name__, detail=str(value))
    save()
    sys.__excepthook__(kind, value, trace)
sys.excepthook = failure

def normalized_output(path, spec, arm):
    data = bytearray(Path(path).read_bytes())
    if spec.get('expected_global_symbol_order_change'):
        assert data[:6] == b'\x7fELF\x02\x01'
        headers = struct.unpack_from('<Q', data, 40)[0]
        entry_size, count = struct.unpack_from('<HH', data, 58)
        sections = [struct.unpack_from('<IIQQQQIIQQ', data, headers+i*entry_size) for i in range(count)]
        sym = next(section for section in sections if section[1] == 2)
        strings = sections[sym[6]]
        table = data[strings[4]:strings[4]+strings[5]]
        symbols = []
        globals_in_order = []
        for index in range(sym[4], sym[4]+sym[5], sym[9]):
            name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, index)
            text = table[name:table.index(0,name)].decode()
            symbols.append((text, info, other, shndx, value, size))
            if info >> 4:
                globals_in_order.append(text)
        if arm == 'candidate':
            assert globals_in_order == spec['expected_global_symbol_order_change'], 'Candidate partial-link globals must follow input order'
        data[sym[4]:sym[4]+sym[5]] = bytes(sym[5])
        data[strings[4]:strings[4]+strings[5]] = bytes(strings[5])
        projection = dict(remaining_file_sha256=hashlib.sha256(data).hexdigest(), symbols=sorted(symbols))
        return hashlib.sha256(json.dumps(projection,sort_keys=True).encode()).hexdigest(), None
    if not spec.get('expected_idata_permission_change'):
        return sha(path), None
    assert data[:2] == b'MZ'
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    assert data[pe:pe+4] == b'PE\0\0'
    count = struct.unpack_from('<H', data, pe+6)[0]
    optional_size = struct.unpack_from('<H', data, pe+20)[0]
    optional = pe + 24
    # PE checksum depends on the corrected characteristics; each raw image is
    # separately parsed below. These two fields are the only allowed changes.
    checksum = struct.unpack_from('<I', data, optional+64)[0]
    data[optional+64:optional+68] = bytes(4)
    total = sum(int.from_bytes(data[index:index+2], 'little') for index in range(0,len(data),2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    assert checksum == (total + len(data)) & 0xffffffff, 'Invalid PE checksum'
    flags = None
    for section in range(count):
        at = optional + optional_size + section*40
        if data[at:at+8].rstrip(b'\0') == b'.idata':
            flags = struct.unpack_from('<I', data, at+36)[0]
            assert flags in (0x40000040, 0xc0000040), ('Unexpected .idata flags', hex(flags))
            if arm == 'candidate':
                assert flags == 0x40000040, 'Candidate GNU .idata must be read-only'
            struct.pack_into('<I', data, at+36, flags & ~0x80000000)
    assert flags is not None, 'Control must actually import data'
    return hashlib.sha256(data).hexdigest(), flags

for name, spec in cases.items():
    traces = dict(baseline=[], candidate=[])
    outputs = {}
    raw_outputs = {}
    idata_flags = {}
    warm_evidence = {}
    if spec.get('warm_cache'):
        for arm in bins:
            folder = root / arm
            folder.mkdir(exist_ok=True)
            driver = folder / spec['driver']
            if not driver.exists():
                driver.symlink_to(bins[arm])
            output = folder / ('image-' + name)
            cache = folder / ('cache-' + name)
            env['BALD_CACHE'] = str(cache)
            warms = []
            for index in range(3):
                if spec.get('force_relink'):
                    output.unlink(missing_ok=True)
                trace = root / f'{name}-{arm}-warm{index}.callgrind'
                cmd = [valgrind, '--tool=callgrind', '--trace-children=no', '--collect-atstart=no', f'--callgrind-out-file={trace}', driver, '--no-fork', '--threads=1', '--stats', *spec['arguments'], '-o', output]
                r = run(cmd)
                assert re.search(r'^summary:\s*0\s*$', trace.read_text(), re.M)
                text = r.stderr.decode(errors='replace')
                (root / f'{name}-{arm}-warm{index}.stderr').write_bytes(r.stderr)
                null = 'bald: null-link:' in text
                layout_reused = [int(n) for n in re.findall(r'incremental layout: reused ([0-9]+) groups', text)]
                if index and not spec.get('force_relink'):
                    assert null, ('Warm-up failed to use null-link path', name, arm, text)
                if spec.get('force_relink'):
                    assert not null, ('Deleted-output control unexpectedly reported null', name, arm)
                    if index:
                        assert layout_reused and max(layout_reused)>0, ('No actual layout reuse during warmup', name, arm, text)
                assert cache.is_file() and cache.stat().st_size > 0
                warms.append(dict(null_link=null, reused_layout_groups=layout_reused, trace_sha256=sha(trace), cache_sha256=sha(cache), output_sha256=sha(output), command=list(map(str,cmd))))
            warm_evidence[arm] = warms
    for pair, order in enumerate([['baseline','candidate'], ['candidate','baseline'], ['baseline','candidate']]):
        for arm in order:
            assert sha(bins[arm]) == identity[arm]['sha256'], 'Binary changed during measurement'
            for filename, digest in report['input_sha256'].items():
                assert sha(root / filename) == digest, ('Input changed', filename)
            driverdir = root / arm
            driverdir.mkdir(exist_ok=True)
            driver = driverdir / spec['driver']
            if not driver.exists():
                driver.symlink_to(bins[arm])
            output = driverdir / ('image-' + name) if spec.get('warm_cache') else root / ('image.exe' if spec['driver'] == 'lld-link' else 'image')
            cache = driverdir / ('cache-' + name)
            env['BALD_CACHE'] = str(cache) if spec.get('warm_cache') else '0'
            if not spec.get('warm_cache') or spec.get('force_relink'):
                output.unlink(missing_ok=True)
            cache_before = cache.read_bytes()[:216] if spec.get('warm_cache') else None
            outarg = [f'/out:{output}'] if spec['driver'] == 'lld-link' else ['-o', str(output)]
            trace = root / f'{name}-{pair}-{arm}.callgrind'
            # Wasm's separate frontend does not fork and rejects native --no-fork.
            execution = ['--threads=1'] if spec['driver'] == 'wasm-ld' else ['--no-fork', '--threads=1']
            if spec.get('warm_cache'):
                execution.append('--stats')
            cmd = [valgrind, '--tool=callgrind', '--trace-children=no', f'--callgrind-out-file={trace}', driver, *execution, *spec['arguments'], *outarg]
            begin = time.monotonic()
            r = run(cmd)
            elapsed = time.monotonic() - begin
            cache_witness = None
            if spec.get('warm_cache'):
                null = b'bald: null-link:' in r.stderr
                layout_reused = [int(n) for n in re.findall(rb'incremental layout: reused ([0-9]+) groups', r.stderr)]
                if spec.get('force_relink'):
                    assert layout_reused and max(layout_reused)>0, ('No actual measured layout reuse', name, arm, r.stderr)
                assert null != bool(spec.get('force_relink')), ('Wrong measured cache path', name, arm, r.stderr)
                cache_after = cache.read_bytes()[:216]
                if not spec.get('force_relink'):
                    assert cache_before[:8] == cache_after[:8] == b'BALDHCE\0'
                    assert cache_before[44:60] == cache_after[44:60] and any(cache_after[44:60]), 'Null link replaced full-record generation'
                cache_witness = dict(null_link=null, reused_layout_groups=layout_reused, header_before=cache_before.hex(), header_after=cache_after.hex(), cache_sha256=sha(cache))
            (root / f'{name}-{pair}-{arm}.stderr').write_bytes(r.stderr)
            count = re.search(r'^summary:\s*(\d+)\s*$', trace.read_text(), re.M)
            assert count and int(count[1]) > 0, 'Missing positive Ir count'
            raw_digest = sha(output)
            digest, flags = normalized_output(output, spec, arm)
            raw_outputs[arm] = raw_digest
            if flags is not None:
                idata_flags[arm] = flags
            if arm in outputs:
                assert outputs[arm] == digest, ('Nondeterministic output', name, arm)
            outputs[arm] = digest
            if spec['runtime']:
                run([output])
            if spec['driver'] == 'wasm-ld':
                run(['node', '-e', 'const fs=require("fs"),want=JSON.parse(process.argv[2]);WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance})=>{const names=Object.keys(instance.exports).filter(n=>typeof instance.exports[n]==="function").sort();if(JSON.stringify(names)!==JSON.stringify(Object.keys(want).sort()))throw new Error("wrong exported function set");for(const [name,value] of Object.entries(want)){if(instance.exports[name]()!==value)throw new Error("wrong value: "+name);}}).catch(e=>{console.error(e);process.exit(1);});', output, json.dumps(spec['expected_exports'])])
            structure = run(['llvm-readobj', '--file-headers', '--sections', '--symbols', output])
            if spec['driver'] == 'lld-link':
                exports = run(['llvm-readobj', '--coff-exports', output]).stdout
                actual_names = re.findall(rb'^\s*Name:\s*(\S+)\s*$', exports, re.M)
                expected_names = [f'f{i}'.encode() for i in range(512)] if name == 'pe-exports512' else [f'value{i}'.encode() for i in range(32)] if name == 'pe-archive32' else []
                assert sorted(actual_names) == sorted(expected_names), ('Unexpected PE export set', name, actual_names)
            if 'expected_import_names' in spec:
                imports = run(['llvm-readobj', '--coff-imports', output]).stdout
                if spec['expected_import_names']:
                    dll_names = re.findall(rb'^\s*Name:\s*(\S+)\s*$', imports, re.M)
                    import_names = re.findall(rb'^\s*Symbol:\s*(\S+)\s+\(', imports, re.M)
                    assert dll_names == [b'sample.dll'], ('Unexpected imported DLL set', name, dll_names)
                    assert sorted(import_names) == sorted(n.encode() for n in spec['expected_import_names']), ('Unexpected import symbol set', name, import_names)
                else:
                    assert b'Import {' not in imports, 'No-import control acquired an import'
            (root / f'{name}-{arm}.structure').write_bytes(structure.stdout)
            traces[arm].append(dict(instructions=int(count[1]), profiler_elapsed_seconds=elapsed, trace_sha256=sha(trace), output_sha256=raw_digest, canonical_output_sha256=digest, cache_witness=cache_witness, command=list(map(str,cmd))))
    assert outputs['baseline'] == outputs['candidate'], ('Unchanged control output differs', name, outputs)
    differences = [(b['instructions']/old['instructions']-1)*100 for old,b in zip(traces['baseline'],traces['candidate'])]
    median = statistics.median(differences)
    report['cases'][name] = dict(traces=traces, warmup_evidence=warm_evidence, paired_instruction_changes_percent=differences, median_instruction_change_percent=median, byte_equality=raw_outputs['baseline'] == raw_outputs['candidate'], normalized_equality=True, allowed_idata_flags=idata_flags, passed=median < 1)
    print(name, f'{median:+.6f}%', flush=True)
    save()
report['status'] = 'passed' if all(v['passed'] for v in report['cases'].values()) else 'rejected'
assert all(sha(path) == identity[arm]['sha256'] for arm,path in bins.items())
save()
raise SystemExit(0 if report['status'] == 'passed' else 1)
