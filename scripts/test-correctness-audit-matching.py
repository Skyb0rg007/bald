#!/usr/bin/env python3
"""F398–417: complete-link frontend matching, relative reports and PE names.

BALD_TEST_FORMAT=elf|pe restricts standalone runs. --reference-only qualifies
fixtures before a candidate build; --emit-performance DIR writes a reproducible
4096-symbol extern-C++ matching control for retired-instruction comparisons.
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from reference_lld import reference_lld

PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument('binary', type=Path)
PARSER.add_argument('--reference-only', action='store_true')
PARSER.add_argument('--emit-performance', type=Path)
ARGS = PARSER.parse_args()
BINARY = ARGS.binary.resolve()
FORMAT = os.environ.get('BALD_TEST_FORMAT')
assert FORMAT in (None, 'elf', 'pe'), FORMAT
ENV = {**os.environ, 'BALD_CACHE': 'off', 'LC_ALL': 'C.UTF-8'}
PAIRS = 0


def run(argv, directory, env=None, success=True):
    result = subprocess.run(list(map(str, argv)), cwd=directory, env=env or ENV,
                            capture_output=True, timeout=60)
    if success:
        assert result.returncode == 0, (argv, result.stdout, result.stderr)
    return result


def assemble(directory, names, target='x86_64-linux-gnu'):
    source = directory / 'symbols.s'
    source.write_text('.text\n' + ''.join(
        f'.globl {json.dumps(name, ensure_ascii=False)}\n{json.dumps(name, ensure_ascii=False)}: ret\n' for name in names))
    obj = directory / 'symbols.o'
    run(['clang', f'--target={target}', '-c', source, '-o', obj], directory)
    return obj


def reference(mode):
    return 'ld' if mode == 'ld' else reference_lld(mode)


def tools(directory, mode):
    ref = reference(mode)
    if ARGS.reference_only:
        return [ref, ref]
    path = directory / mode
    path.symlink_to(BINARY)
    return [path, ref]


def exports(output, names):
    data = output.read_bytes()
    table = struct.unpack_from('<Q', data, 40)[0]
    size, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + size * i) for i in range(count)]
    symbols = next(h for h in headers if h[1] == 11)
    versions = next(h for h in headers if h[1] == 0x6fffffff)
    strings = headers[symbols[6]]
    strings = data[strings[4]:strings[4] + strings[5]]
    found = set()
    for at in range(symbols[4], symbols[4] + symbols[5], symbols[9]):
        name, _, _, section, _, _ = struct.unpack_from('<IBBHQQ', data, at)
        name = strings[name:].split(b'\0', 1)[0].decode()
        if section and name in names:
            version = struct.unpack_from('<H', data, versions[4] + 2 * ((at - symbols[4]) // symbols[9]))[0]
            assert version == 2, (name, version)
            found.add(name)
    return found


def matching(directory, mode, names, body, expected, locale='C.UTF-8'):
    global PAIRS
    directory.mkdir()
    obj = assemble(directory, names)
    script = directory / 'version.map'
    script.write_text(f'V {{ global: {body}; local: *; }};')
    results = []
    for index, tool in enumerate(tools(directory, mode)):
        out = directory / f'out{index}.so'
        result = run([tool, '-shared', '--version-script', script, obj, '-o', out], directory,
                     env={**ENV, 'LC_ALL': locale}, success=False)
        results.append((result.returncode == 0, exports(out, names) if result.returncode == 0 else None))
        if result.returncode and expected is not None: print(directory.name, result.stderr.decode(errors='replace'))
    assert results[0] == results[1], (directory.name, results)
    assert results[0] == (True, set(expected)), (directory.name, results, expected)
    PAIRS += 1


def cpp_matching(directory, mode, cases):
    body = 'extern "C++" { ' + '; '.join(json.dumps(text) for _, text in cases) + '; }'
    matching(directory, mode, [name for name, _ in cases], body, [name for name, _ in cases])


LLVM = [
    ('_Z1fIJiiEEvDTsZT_E', 'void f<int, int>(decltype(sizeof...(int, int)))'),
    ('_Z1fIXsPiLi1ELi2EEEEvv', 'void f<sizeof... (int, 1, 2)>()'),
    ('_Z1fIcTk1DIlEiEvT_T0_', 'void f<char, int>(char, int)'),
    ('_Z1fIiEvDTqufp_fp_fp_E', 'void f<int>(decltype(fp ? fp : fp))'),
    ('_Z1fIiEvDTszfp_E', 'void f<int>(decltype(sizeof (fp)))'),
    ('_Z1fIiEvDTcvlfp_E', 'void f<int>(decltype((long)(fp)))'),
    ('_Z1fIiEvDTcldtfp_3fooLi1ELi2EEE', 'void f<int>(decltype(fp.foo(1, 2)))'),
    ('_Z1fIiEvDTgsnwcvPvLi0E_1TEE', 'void f<int>(decltype(::new((void*)(0)) T))'),
    ('_Z1fIiEvDTaantL_Z1aEL_Z1bEE', 'void f<int>(decltype(!a && b))'),
    ('_RNvCs1234_7mycrate3foo', 'mycrate::foo'),
    ('__ZN3foo3barEv', 'foo::bar()'),
    ('._Z3foov', '.foo()'),
    ('___Z3foov_block_invoke', 'invocation function for block in foo()'),
    ('_ZN1DCI21BEi', 'D::D(int)'),
    ('_ZN1DCI21CIiEET_', 'D::D(int)'),
    ('_Z1fIiEvT_PDTplfp_fp_E', 'void f<int>(int, decltype(fp + fp)*)'),
    ('_Z2dvI1QEDTclclsr3stdE7declvalIT_EELi1EEES1_', 'decltype(std::declval<Q>()(1)) dv<Q>(Q)'),
    ('_Z3cstIdEDTplsclfp_cvifp_ET_', 'decltype(static_cast<long>(fp) + (int)(fp)) cst<double>(double)'),
    ('_Z1fIXtl1AdxLi0ELi1EEEEvv', 'void f<A{[0] = 1}>()'),
    ('_Z6foldl1IJLi1ELi2ELi3EEEv1AIXfLplLi1ET_EE', 'void foldl1<1, 2, 3>(A<(1 + ... + (1, 2, 3))>)'),
    ('_Z1fIXfLpm1x1yEEvv', 'void f<(x ->* ... ->* (y...))>()'),
    ('_ZZ5outerIiEvT_ENKUlS0_T0_E_clIidEEDaS0_S1_', "auto void outer<int>(int)::'lambda'(int, auto)::operator()<int, double>(int, auto) const"),
    ('_ZZ1fvENKUlTyT_E_clIiEEDaS_', "auto f()::'lambda'<typename $T>($T)::operator()<int>($T) const"),
    ('_ZZN1S1mIiEEvT_iEd_NKUlS1_E_clIiEEDaS1_', "auto void S::m<int>(int, int)::'lambda'(int)::operator()<int>(int) const"),
    ('_Z1fILDn0EEvv', 'void f<nullptr>()'),
    ('_Z1fILDnEEvv', 'void f<nullptr>()'),
    ('_Z1fILd4000000000000000EEvv', 'void f<0x1p+1>()'),
    ('_Z1fILf40400000EEvv', 'void f<0x1.8p+1f>()'),
    ('_Z2ldILe3fffc000000000000000EEvv', 'void ld<0xcp-3L>()'),
    ('_Z1fCd', 'f(double complex)'),
    ('_Z1fGd', 'f(double imaginary)'),
    ('_Z2rqIlQgtstT_Li1EEvS0_', 'void rq<long>(T)'),
    ('_Z1fIiEvT_QsrT_1x', 'void f<int>(int) requires T::x'),
    ('_Z3conITkNS_5SmallEiEvT_', 'void con<int>(int)'),
    ('_Z1gDB12_DU3_', 'g(_BitInt(12), unsigned _BitInt(3))'),
    ('_Z3foov.isra.0.cold', 'foo() (.isra.0.cold)'),
]
GNU = [
    ('_ZN7mycrate3foo17h0123456789abcdefE', 'mycrate::foo'),
    ('_RNvCs1234_7mycrate3bar', 'mycrate::bar'),
    ('._Z3foov', '.foo()'), ('$_Z3barv', '$bar()'),
]


def relative_reports(directory):
    global PAIRS
    directory.mkdir()
    for bits, target, word in [(64, 'x86_64-linux-gnu', '.quad'), (32, 'i386-linux-gnu', '.long')]:
        source = directory / f'rel{bits}.s'
        source.write_text(f'.data\n.p2align {3 if bits == 64 else 2}\n.globl ptr\nptr: {word} target+7\n{word} target+19\n.globl target\n.hidden target\ntarget: {word} 0\n')
        obj = directory / f'rel{bits}.o'
        run(['clang', f'--target={target}', '-c', source, '-o', obj], directory)
        candidate = directory / f'candidate{bits}'
        candidate.mkdir()
        for index, tool in enumerate(tools(candidate, 'ld')):
            for packed in [False, True]:
                out = directory / f'rel{bits}-{index}-{packed}.so'
                flags = ['-z', 'pack-relative-relocs'] if packed else []
                result = run([tool, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', '-shared',
                              '-z', 'report-relative-reloc', *flags, obj, '-o', out], directory)
                text = (result.stdout + result.stderr).decode()
                lines = [line for line in text.splitlines() if 'RELATIVE (offset:' in line]
                assert len(lines) == 2, (out, text)
                assert all("against 'target' for section '.data'" in line for line in lines), text
                assert all(('addend:' in line) == (bits == 64) for line in lines), text
                if packed:
                    assert {int(re.search(r'offset: (0x[0-9a-f]+)', line)[1], 16) for line in lines} == relr_offsets(out, bits), text
            PAIRS += 1


def relr_offsets(path, bits):
    data = path.read_bytes()
    if bits == 64:
        table = struct.unpack_from('<Q', data, 40)[0]
        size, count = struct.unpack_from('<HH', data, 58)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + size * i) for i in range(count)]
    else:
        table = struct.unpack_from('<I', data, 32)[0]
        size, count = struct.unpack_from('<HH', data, 46)
        headers = [struct.unpack_from('<IIIIIIIIII', data, table + size * i) for i in range(count)]
    records = next(h for h in headers if h[1] == 19)
    word = bits // 8
    entries = struct.iter_unpack('<Q' if bits == 64 else '<I', data[records[4]:records[4] + records[5]])
    addresses, base = set(), 0
    for (entry,) in entries:
        if entry & 1:
            addresses.update(base + (bit - 1) * word for bit in range(1, bits) if entry & (1 << bit))
            base += (bits - 1) * word
        else:
            addresses.add(entry)
            base = entry + word
    return addresses


def pe_names(directory):
    global PAIRS
    directory.mkdir()
    names = ['mainCRTStartup', '_ZN1DCI21BEi', '??$nttp@$MH04@ns@@YAXXZ', '??__K_lit@ns@@YAH_K@Z']
    obj = assemble(directory, names, 'x86_64-windows-msvc')
    cpp = directory / 'templates.cc'
    cpp.write_text('template<class T,unsigned N>struct SV{}; template<class T>struct Box{}; void f(SV<int,4>*,Box<Box<int>>*){}')
    templates = directory / 'templates.o'
    run(['clang++', '--target=x86_64-windows-gnu', '-c', '-fno-exceptions', cpp, '-o', templates], directory)
    expected = ['D::D(int)', 'void __cdecl ns::nttp<5>(void)', 'int __cdecl ns::operator ""_lit(unsigned __int64)', 'f(SV<int, 4u>*, Box<Box<int>>*)']
    for index, tool in enumerate(tools(directory, 'lld-link')):
        out, report = directory / f'out{index}.exe', directory / f'out{index}.map'
        run([tool, '/entry:mainCRTStartup', '/subsystem:console', '/opt:noref', '/timestamp:0', f'/out:{out}', f'/lldmap:{report}', obj, templates], directory)
        text = report.read_text()
        assert all(name in text for name in expected), (expected, text)
    PAIRS += 1


def performance(directory):
    directory.mkdir(parents=True, exist_ok=True)
    obj = assemble(directory, [f'_ZN5bench8func{i:04}Ev' for i in range(4096)])
    script = directory / 'matching.map'
    script.write_text('V { global: extern "C++" { bench::func*; }; local: *; };')
    (directory / 'commands.json').write_text(json.dumps({
        'modes': ['ld', 'ld.lld'], 'flags': ['-shared', '--build-id=none', '--version-script', str(script), str(obj), '-o', str(directory / 'out.so')],
        'expected_exports': 4096}, indent=2) + '\n')


if ARGS.emit_performance:
    performance(ARGS.emit_performance.resolve())
with tempfile.TemporaryDirectory(prefix='bald-audit-matching-') as tmp:
    work = Path(tmp)
    if FORMAT in (None, 'elf'):
        matching(work / 'llvm-empty-not', 'ld.lld', ['fa', 'f]', 'fbb'], 'f[!]', ['fa', 'f]'])
        matching(work / 'llvm-empty-caret', 'ld.lld', ['fa', 'f]', 'fbb'], 'f[^]', ['fa', 'f]'])
        matching(work / 'llvm-not-then-bracket', 'ld.lld', ['fa]', 'f]]', 'fa'], 'f[!]]', ['fa]', 'f]]'])
        # bald matches bytes in every locale; GNU ld agrees only under C.
        matching(work / 'gnu-locale-C', 'ld', ['fé', 'fab'], 'f?', [], 'C')
        for locale in ['C', 'C.UTF-8']:
            matching(work / f'llvm-locale-{locale}', 'ld.lld', ['fé', 'fab'], 'f?', [], locale)
        matching(work / 'gnu-incomplete-range', 'ld', ['f[a-', 'fa'], 'f[a-', [])
        for index, pattern in enumerate(['f[[:alpha:]]', 'f[:]']):
            directory = work / f'gnu-colon-{index}'
            directory.mkdir()
            obj = assemble(directory, ['fa'])
            script = directory / 'version.map'
            script.write_text(f'V {{ global: {pattern}; }};')
            for tool in tools(directory, 'ld'):
                assert run([tool, '-shared', obj, '--version-script', script, '-o', directory / 'out.so'], directory, success=False).returncode != 0
            PAIRS += 1
            matching(work / f'gnu-quoted-{index}', 'ld', [pattern, 'fa'], json.dumps(pattern), [pattern])
        cpp_matching(work / 'llvm-cpp', 'ld.lld', LLVM)
        cpp_matching(work / 'gnu-cpp', 'ld', GNU)
        rejected = ['_ZNK4llvm8ArrayRefImEcvSt6vectorImSaImEEEv', '_ZZ3usevENK3$_1clIJiiiEEEDaDpT_']
        matching(work / 'llvm-fallback', 'ld.lld', rejected,
                 'extern "C++" { ' + '; '.join(json.dumps(name) for name in rejected) + '; }', rejected)
        relative_reports(work / 'relative')
    if FORMAT in (None, 'pe'):
        pe_names(work / 'pe')
print(f'PASS: {PAIRS} matching/report/map reference comparisons')
