#!/usr/bin/env python3
"""F372–F375, F383, F385–F387, F389–F393: full-link frontend contracts."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from reference_lld import reference_lld

BINARY = Path(sys.argv[1]).resolve()
ENV = {**os.environ, 'BALD_CACHE': 'off'}
PAIRS = 0
FORMAT = os.environ.get('BALD_TEST_FORMAT')
assert FORMAT in (None, 'elf', 'pe', 'wasm'), FORMAT
MODES = {None: {'ld', 'ld.lld', 'lld-link', 'wasm-ld'}, 'elf': {'ld', 'ld.lld'},
         'pe': {'lld-link'}, 'wasm': {'wasm-ld'}}[FORMAT]


def run(argv, directory):
    return subprocess.run(list(map(str, argv)), cwd=directory, capture_output=True,
                          timeout=60, env=ENV)


def elf_section(path, wanted):
    data = path.read_bytes()
    table = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + entsize * i)
               for i in range(count)]
    names = headers[names]
    strings = data[names[4]:names[4] + names[5]]
    for header in headers:
        if strings[header[0]:].split(b'\0', 1)[0] == wanted:
            return data[header[4]:header[4] + header[5]]
    raise AssertionError((path, wanted))


def pe_fields(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    optional = pe + 24
    return (struct.unpack_from('<II', data, optional + 32),
            struct.unpack_from('<QQQQ', data, optional + 72))


def manifest_id(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    rva = struct.unpack_from('<I', data, pe + 24 + 112 + 16)[0]
    for i in range(count):
        section = pe + 24 + optional_size + i * 40
        size, addr, rawsize, offset = struct.unpack_from('<IIII', data, section + 8)
        if addr <= rva < addr + max(size, rawsize):
            root = offset + rva - addr
            break
    else:
        raise AssertionError('no resource section')
    named, ids = struct.unpack_from('<HH', data, root + 12)
    for i in range(named + ids):
        kind, child = struct.unpack_from('<II', data, root + 16 + i * 8)
        if kind == 24:
            return struct.unpack_from('<I', data, root + (child & 0x7fffffff) + 16)[0]
    raise AssertionError('no manifest')


with tempfile.TemporaryDirectory(prefix='bald-cross-options-') as tmp:
    work = Path(tmp)
    for mode in ['ld', 'ld.lld', 'lld-link', 'wasm-ld']:
        (work / mode).symlink_to(BINARY)
    (work / 'a.s').write_text('''
.globl _start
.text
_start: mov $7,%edi; mov $60,%eax; syscall
.globl foo
foo: ret
.data
.quad 1
.section .unused,"ax"
.byte 0x90
''')
    assert run(['as', 'a.s', '-o', 'a.o'], work).returncode == 0
    (work / 'cn.s').write_text('''
.globl _start
_start: call *foo@GOTPCREL(%rip)
ret
.globl foo
foo: ret
''')
    assert run(['as', 'cn.s', '-o', 'cn.o'], work).returncode == 0

    def pair(mode, flags, obj='a.o', decode=None, expected=None, reference=None):
        global PAIRS
        if mode not in MODES:
            return None
        results = []
        for index, tool in enumerate([str(work / mode), reference or ('ld' if mode == 'ld' else reference_lld(mode))]):
            output = work / f'{mode}-{index}.out'
            output.unlink(missing_ok=True)
            command = ([tool, *flags, obj, f'/out:{output}'] if mode == 'lld-link'
                       else [tool, *flags, obj, '-o', output])
            result = run(command, work)
            success = result.returncode == 0
            results.append((success, decode(output) if success and decode else None))
            if expected is not None:
                assert success == expected, (command, result.stdout, result.stderr)
        assert results[0] == results[1], (mode, flags, results)
        PAIRS += 1
        return results[0]

    for mode in ['ld', 'ld.lld']:
        forms = [['--filter=x.so'], ['--auxiliary=x.so']]
        if mode == 'ld':
            forms += [['-Fx.so'], ['-fx.so']]
        for flags in forms:
            pair(mode, flags, expected=False)
            pair(mode, ['-shared', *flags], expected=True)
        for flags in [['-z', 'execute-only'], ['-O', '0x1']]:
            pair(mode, flags)
        for flag in ['--fix-cortex-a8', '--fix-cortex-a53-843419', '--cmse-implib',
                     '--relax-gp', '--toc-optimize', '--pcrel-optimize']:
            pair(mode, [flag], expected=False)
        for keyword in ['force-bti', 'pac-plt', 'bti-report=warning', 'gcs=always',
                        'gcs-report=warning', 'zicfilp=unlabeled']:
            pair(mode, ['-z', keyword], expected=mode == 'ld')

    for mode in ['ld', 'ld.lld']:
        for flags, reference in [(['-nopie'], 'mold'), (['--nopie'], 'mold'),
                                 (['--no-threads'], 'ld.gold'),
                                 (['--demangle=gnu-v3'], 'ld.gold'),
                                 (['--plugin-opt=unknown-option'], 'mold')]:
            accepted = mode == 'ld' or flags[0] not in ['-nopie', '--nopie']
            pair(mode, flags, reference=reference if accepted else None, expected=accepted)
        pair(mode, ['--demangle=gnu'], reference='ld.gold' if mode == 'ld' else None, expected=False)

    for value in (['010', '0x10', '8junk', ' 4', '+3'] if 'ld' in MODES else []):
        for joined in [True, False]:
            flags = [f'--spare-dynamic-tags={value}'] if joined else ['--spare-dynamic-tags', value]
            deltas = []
            for tool in [str(work / 'ld'), 'ld']:
                sizes = []
                for extra in [['--spare-dynamic-tags=0'], flags]:
                    output = work / 'spare.so'
                    result = run([tool, '-shared', *extra, 'a.o', '-o', output], work)
                    assert result.returncode == 0, (tool, extra, result.stderr)
                    sizes.append(len(elf_section(output, b'.dynamic')))
                deltas.append(sizes[1] - sizes[0])
            assert deltas[0] == deltas[1], (flags, deltas)
            PAIRS += 1
    for value in ['0220', '+0x90', ' 0x90', '0x2e']:
        pair('ld', ['-z', f'call-nop=prefix-{value}'], obj='cn.o',
             decode=lambda path: elf_section(path, b'.text'), expected=True)
    for mode, values in [('ld', ['+0x2000', ' 0x2000']), ('ld.lld', ['0b10000000000000'])]:
        for value in values:
            pair(mode, ['-z', f'max-page-size={value}'], expected=True)
    pair('ld', ['-z', 'stack-size=0x8000000000000000'], expected=False)
    for flags in [['-z', 'stack-size=0b100'], ['-z', 'dead-reloc-in-nonalloc=*=0b11'],
                  ['--image-base=0b1000000000000000000000'], ['--threads', '2'],
                  ['--shuffle-sections', '*=0b1'], ['--shuffle-sections', '*=-2'],
                  ['--lto-O02'], ['--error-limit=-5']]:
        pair('ld.lld', flags, expected=True)
    for flags in [['--threads=+2'], ['--threads=0x2'], ['--shuffle-sections=a=b=1'], ['--lto-O=2'],
                  ['--call-graph-profile-sort'], ['-O', '+2'], ['--error-limit=0x5'],
                  ['--error-limit=+5'], ['--oformat=ihex'], ['--oformat=srec'],
                  ['--orphan-handling=discard'], ['-b', 'elf64-x86-64'],
                  ['--compress-debug-sections=zlib-gabi']]:
        pair('ld.lld', flags, expected=False)
    pair('ld', ['-Ofoo'], expected=True)
    pair('ld', ['--defsym=x=$10'], expected=True)
    (work / 'format.ld').write_text('OUTPUT_FORMAT(ihex)')
    pair('ld.lld', ['-T', 'format.ld'], expected=False)
    for flag in (['--gc-sections', '--gc-sections', '--no-gc-sections'] if 'ld.lld' in MODES else []):
        log = work / 'gc.txt'
        log.unlink(missing_ok=True)
        pair('ld.lld', [flag, f'--print-gc-sections={log}'], expected=True)
        if flag == '--gc-sections':
            # The reference ran last; inspect both writers independently.
            for tool in [str(work / 'ld.lld'), reference_lld('ld.lld')]:
                result = run([tool, flag, f'--print-gc-sections={log}', 'a.o', '-o', 'gc.out'], work)
                assert result.returncode == 0 and b'.unused' in log.read_bytes(), result.stderr

    (work / 'w.c').write_text('void entry(void) {}\n')
    assert run(['clang', '--target=wasm32-unknown-unknown', '-c', 'w.c', '-o', 'w.o'], work).returncode == 0
    for flags, valid in [(['-z', 'stack-size=0O20'], False),
                         (['-z', 'stack-size=0b10000000000000000'], True),
                         (['--error-limit=-5'], True), (['--error-limit=+5'], False),
                         (['--threads=0x2'], False),
                         (['--threads=0x2', '--thinlto-jobs=1'], True)]:
        pair('wasm-ld', ['--no-entry', *flags], obj='w.o', expected=valid)

    (work / 'p.c').write_text('void mainCRTStartup(void) {}\n')
    assert run(['clang', '--target=x86_64-windows-gnu', '-c', 'p.c', '-o', 'p.obj'], work).returncode == 0
    base = ['/nologo', '/entry:mainCRTStartup', '/subsystem:console']
    for flags in [['/align:0x2000,5'], ['/filealign:0x400,7'], ['/stack:0x100000,'],
                  ['/heap:0x100000,'], ['/threads:0x2'], ['/errorlimit:-5']]:
        pair('lld-link', [*base, *flags], obj='p.obj', decode=pe_fields, expected=True)
    for flag in ['/errorlimit:+5', '/errorlimit:0x5', '/functionpadmin:0O4', '/stack:0O20000']:
        pair('lld-link', [*base, flag], obj='p.obj', expected=False)
    for value in ['010', '0x2']:
        pair('lld-link', [*base, f'/manifest:embed,id={value}', '/manifestuac:no'],
             obj='p.obj', decode=manifest_id, expected=True)

print(f'Cross-cutting option policies: {PAIRS} complete-link differential pairs passed')
