#!/usr/bin/env python3
"""Finite GNU/LLD MEMORY grammar, native identity and attribute shipping gates."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld

ROOT = Path(__file__).resolve().parent.parent
ENTRY = '.globl _start\n.text\n_start: mov $7,%edi; mov $60,%eax; syscall\n'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(command, cwd):
    result = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=60)
    return {'argv': list(map(str, command)), 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace'), 'stderr_hex': result.stderr.hex()}


def elf(data):
    assert data[:4] == b'\x7fELF' and data[5] == 1
    bits = 64 if data[4] == 2 else 32
    kind, machine = struct.unpack_from('<HH', data, 16)
    if bits == 64:
        entry, phoff, shoff = struct.unpack_from('<QQQ', data, 24)
        phsize, phnum, shsize, shnum, names_id = struct.unpack_from('<HHHHH', data, 54)
        headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shsize) for i in range(shnum)]
        loads = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * phsize) for i in range(phnum)]
    else:
        entry, phoff, shoff = struct.unpack_from('<III', data, 24)
        phsize, phnum, shsize, shnum, names_id = struct.unpack_from('<HHHHH', data, 42)
        headers = [struct.unpack_from('<IIIIIIIIII', data, shoff + i * shsize) for i in range(shnum)]
        raw = [struct.unpack_from('<IIIIIIII', data, phoff + i * phsize) for i in range(phnum)]
        loads = [(p[0], p[6], p[1], p[2], p[3], p[4], p[5], p[7]) for p in raw]
    names = headers[names_id]
    strings = data[names[4]:names[4] + names[5]]
    selected = {}
    for sh in headers:
        name = strings[sh[0]:].split(b'\0', 1)[0]
        if name not in [b'.text', b'.probe', b'.query']:
            continue
        payload = None if sh[1] == 8 else data[sh[4]:sh[4] + sh[5]].hex()
        mapped = []
        for ty, flags, offset, va, pa, filesz, memsz, align in loads:
            if ty == 1 and sh[5] and va <= sh[3] and sh[3] + sh[5] <= va + memsz:
                if payload is not None:
                    assert data[offset + sh[3] - va:offset + sh[3] - va + sh[5]].hex() == payload
                mapped.append({'flags': flags, 'physical': pa + sh[3] - va})
        selected[name.decode()] = {'type': sh[1], 'flags': sh[2], 'address': sh[3],
                                  'size': sh[5], 'bytes': payload, 'loads': mapped}
    assert '.text' in selected
    return {'class': bits, 'type': kind, 'machine': machine, 'entry': entry, 'sections': selected}


def case(suite, label, script, mode='gnu', route='direct', partial=False, assembly=ENTRY):
    script = script if isinstance(script, bytes) else script.encode()
    # A relocatable image also retains empty input .data/.bss at address zero.
    if partial:
        script = script.replace(b'0x400000', b'0').replace(b'.query : ALIGN(4096)', b'.query 0 :')
    return dict(suite=suite, label=label, script=script,
                mode=mode, route=route, partial=partial, assembly=assembly)


def grammar():
    fields = ['ORIGIN = 0x400000, LENGTH = 4096', 'org = 0x400000, len = 4096',
              'o = 0x400000, l = 4096', 'ORIGIN = 0x400000 LENGTH = 4096',
              'LENGTH = 4096, ORIGIN = 0x400000', 'ORIGIN = 1, ORIGIN = 0x400000, LENGTH = 4096',
              'ORIGIN = 0x400000, LENGTH = 4096, LENGTH = 8192',
              'ORIGIN = 0x400000,, LENGTH = 4096', ', ORIGIN = 0x400000, LENGTH = 4096',
              'ORIGIN = 0x400000', 'LENGTH = 4096']
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for partial in [False, True]:
                for index, field in enumerate(fields + fields[:1]):
                    script = f'MEMORY {{ RAM (rx) : {field} }} SECTIONS {{ .text : {{ *(.text) }} > RAM }}'
                    yield case('grammar', f'field-{index}', script, mode, route, partial)


def names():
    for suffix in [b'\xff', b'\xfe', b'\xc3', b'ascii', 'é'.encode(), '�'.encode()]:
        name = b'"id_' + suffix + b'"'
        decoy = b'"decoy_\xef\xbf\xbd"' if suffix == '�'.encode() else b'"id_\xef\xbf\xbd"'
        for kind in ['region', 'alias', 'alias-separated', 'load', 'redeclare']:
            if kind in ['region', 'redeclare']:
                decl = (b'MEMORY { ' + decoy + b' : ORIGIN = 0x600000, LENGTH = 0x20000 '
                        + name + b' : ORIGIN = 0x400000, LENGTH = 0x10000 } ')
                if kind == 'redeclare':
                    decl = b'MEMORY { ' + name + b' : ORIGIN = 0x700000, LENGTH = 0x1000 } ' + decl
                target, trailer = name, b''
            elif kind.startswith('alias'):
                # Without the comma GNU's expression lookahead reads `bad` as
                # a decimal-suffix integer. Keep that rejection control and
                # also exercise actual byte-preserving alias resolution.
                separator = b', ' if kind == 'alias-separated' else b' '
                decl = (b'MEMORY { good : ORIGIN = 0x400000, LENGTH = 0x10000' + separator + b'bad : ORIGIN = 0x600000, LENGTH = 0x20000 } '
                        b'REGION_ALIAS(' + decoy + b', bad) REGION_ALIAS(' + name + b', good) REGION_ALIAS("chain", ' + name + b') ')
                target, trailer = b'chain', b''
            else:
                decl = (b'MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 ' + decoy +
                        b' : ORIGIN = 0x600000, LENGTH = 0x20000 ' + name + b' : ORIGIN = 0x800000, LENGTH = 0x10000 } ')
                target, trailer = b'ram', b' AT> ' + name
            script = decl + b'SECTIONS { .text : { *(.text) } > ' + target + trailer + b' .query : ALIGN(4096) { QUAD(ORIGIN(' + target + b')); QUAD(LENGTH(' + target + b')); } > ' + target + b' }'
            for route in ['direct', 'include']:
                for partial in [False, True]:
                    yield case('names', kind + '-' + suffix.hex(), script, route=route, partial=partial)
    for mode in ['gnu', 'lld']:
        for name in [b'bad', b'BAD', b'faceh', b'abcO', b'abDX', b'$bad',
                     b'bad-ram', b'bad.ram', b'bad/ram', b'badram', b'abc', b'badK', b'$badx',
                     b'fffffffffffffffffhRAM', b'$fffffffffffffffff_name']:
            for separator in [b' ', b', ']:
                for quoted in [False, True]:
                    token = b'"' + name + b'"' if quoted else name
                    script = (b'MEMORY { first : ORIGIN = 0x400000, LENGTH = 0x10000' + separator + token +
                              b' : ORIGIN = 0x600000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } >first }')
                    for route in ['direct', 'include']:
                        yield case('names', 'numeric-lookahead-' + name.hex() + '-' + separator.hex() + '-' + str(quoted), script, mode, route)
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for declaration in [b'ram', b'"ram"', b'"ram\xc3\xa9"', b'"ram\xef\xbf\xbd"', b'"INCLUDE"']:
                bare = declaration.strip(b'"')
                for quote in ([False, True] if bare == b'ram' else [True]):
                    use = b'"' + bare + b'"' if quote else bare
                    base = b'MEMORY { ' + declaration + b' : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                    fixtures = [('select', b'SECTIONS { .text : { *(.text) } > ' + use + b' }'),
                                ('query', b'MEMORY { code : ORIGIN = 0x600000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } >code .query : ALIGN(4096) { QUAD(ORIGIN(' + use + b')); QUAD(LENGTH(' + use + b')); } >code }'),
                                ('alias', b'REGION_ALIAS("code", ' + use + b') SECTIONS { .text : { *(.text) } > code }')]
                    for label, layout in fixtures:
                        yield case('names', label + '-' + declaration.hex() + '-' + str(quote), base + layout, mode, route)
            for use in [b'ram', b'"ram"']:
                script = b'MEMORY { ram : ORIGIN = 0x400000, LENGTH = 0x10000 "ram" : ORIGIN = 0x500000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } > ' + use + b' }'
                yield case('names', 'collision-' + use.hex(), script, mode, route)
            yield case('names', 'unused-quoted', b'MEMORY { "unused" : ORIGIN = 0x500000, LENGTH = 0x10000 ram : ORIGIN = 0x400000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } >ram }', mode, route)
            for alias in [b'REGION_ALIAS("a\xff", missing)', b'REGION_ALIAS("a\xff", later) MEMORY { later : ORIGIN = 0x400000, LENGTH = 0x10000 }']:
                yield case('names', 'missing-or-forward-' + alias.hex(), alias + b' SECTIONS { .text : { *(.text) } >"a\xff" }', mode, route)


def attributes():
    path = ROOT / 'scripts/results/correctness-memory-attributes-2026-10-26/matrix.json.gz'
    for row in json.loads(gzip.decompress(path.read_bytes()))['rows']:
        label = f"{row['kind']}-{row['attribute']}-{row['explicit']}"
        yield case('attributes', label, row['script'], row['mode'], assembly=row['assembly'])
        if row['attribute'] in ['w', 'r!w', 'r!w!x', 'r!!w'] and not row['explicit']:
            yield case('attributes', label, row['script'], row['mode'], 'include', assembly=row['assembly'])
        if row['attribute'] not in ['w', 'r!w', 'r!w!x', 'r!!w'] or row['explicit']:
            continue
        for edge in ['sole', 'overflow', 'redeclare']:
            script = row['script']
            if edge == 'sole':
                script = script.replace('fallback (a)', 'fallback')
                at = script.rfind('}')
                script = script[:at] + '/DISCARD/ : { *(.data .bss) } ' + script[at:]
            elif edge == 'overflow':
                script = script.replace('LENGTH = 0x10000', 'LENGTH = 0', 1)
            else:
                script = script.replace('fallback (a)', 'first (a) : ORIGIN = 0x500000, LENGTH = 0x10000\nfallback (a)')
            yield case('attributes', edge + '-' + label, script, row['mode'], 'include', assembly=row['assembly'])
    tokens = ['', '!', '!!', 'r', 'rw', 'r!w', 'r w', 'r\tw', 'r\nw', 'R W', 'r ! w',
              'r/**/w', 'r/*x*/w', 'r,w', 'z', 'r /**/ w', 'r/**/', '/**/rw',
              'r!!w', 'r! !w', '"r!!w"', '"rw"', '"l"', 'l', 'L']
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for token in tokens + tokens[3:4]:
                script = f'MEMORY {{ ram ({token}) : ORIGIN = 0x400000, LENGTH = 0x10000 }} SECTIONS {{ .text : {{ *(.text) }} >ram }}'
                yield case('attributes', 'token-' + repr(token), script, mode, route)


    # A fixed VMA does not exempt LLD from MEMORY eligibility. GNU preserves
    # its fixed-address bypass. Discard unused empty input sections here.
    for mode in ['gnu', 'lld']:
        for attrs in ['', '()', '(!)', '(!!)', '(a)']:
            for fixed in [False, True]:
                for explicit in [False, True]:
                    script = (f'MEMORY {{ RAM {attrs} : ORIGIN = 0x400000, LENGTH = 0x10000 }} '
                              'SECTIONS { .text ' + ('0x400000 ' if fixed else '') +
                              ': { *(.text) } ' + ('>RAM ' if explicit else '') +
                              '/DISCARD/ : { *(.data .bss) } }')
                    yield case('attributes', f'eligibility-{attrs}-{fixed}-{explicit}', script, mode)


def punctuation():
    for name in [b'ram,', b'r:', b'r=', b'r\xff,', b'r\xfe=', b'r\xc3:', b'r\xef\xbf\xbd,']:
        spellings = [b'"' + name + b'"']
        if name.isascii():
            spellings.append(name)
        for declaration in spellings:
            for selector in spellings:
                for kind in ['select', 'load', 'alias']:
                    for route in ['direct', 'include']:
                        for partial in [False, True]:
                            quoted = b'"' + name + b'"'
                            origin = b'0x800000' if kind == 'load' else b'0x400000'
                            prefix = (b'MEMORY { code : ORIGIN = 0x400000, LENGTH = 0x10000 ' +
                                      declaration + b' : ORIGIN = ' + origin + b', LENGTH = 0x20000 } ')
                            if kind == 'alias':
                                prefix += b'REGION_ALIAS("a,", ' + quoted + b') '
                                selector = b'"a,"'
                            actual = b'code' if kind == 'load' else selector
                            trailer = b' AT>' + selector if kind == 'load' else b''
                            script = (prefix + b'SECTIONS { .text : { *(.text) } >' + actual + trailer +
                                      b' .query : ALIGN(4096) { QUAD(ORIGIN(' + quoted + b')); QUAD(LENGTH(' + quoted +
                                      b')); } >' + actual + b' /DISCARD/ : { *(.data .bss) } }')
                            item = case('punctuation', f'{kind}-{declaration.hex()}-{selector.hex()}',
                                        script, 'gnu', route, partial)
                            item['expected_accept'] = True
                            yield item


def dynamic():
    """Expressions and identities are exercised by native query consumers."""
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for partial in [False, True]:
                for name in [b'ram', b'"r\xff"', b'"r\xfe"', b'"r\xc3"', b'"r\xef\xbf\xbd"']:
                    for kind in ['symbol', 'query', 'alias', 'redeclare', 'missing', 'collision']:
                        for bias, extent in [(0, 0x10000), (4096, 0x18000), (0, 0x10000), (0, 0x10000)]:
                            # LLD -r ignores nonzero VMAs. The partial fixture
                            # retains dynamic lengths/queries at zero origin.
                            base = 0 if partial else 0x400000
                            delta = 0 if partial else bias
                            prefix = f'base = {base}; bias = {delta}; extent = {extent}; '.encode()
                            prefix += b'MEMORY { prior : ORIGIN = base, LENGTH = 0 } '
                            prefix += b'REGION_ALIAS("before", prior) '
                            origin = b'base + bias'
                            if kind == 'query':
                                origin = b'ORIGIN(before) + LENGTH(before) + bias'
                            declarations = (b'MEMORY { ' + name + b' (rwx) : ORIGIN = ' + origin +
                                            b', LENGTH = extent "unused" : ORIGIN = base + 0x200000, LENGTH = extent } ')
                            target = name
                            if kind == 'alias':
                                declarations += b'REGION_ALIAS("a\xff", ' + name + b') REGION_ALIAS("chain", "a\xff") '
                                target = b'chain'
                            elif kind == 'redeclare':
                                declarations = (b'MEMORY { ' + name + b' : ORIGIN = base + 0x200000, LENGTH = 1 } ' + declarations)
                            elif kind == 'missing':
                                target = b'"absent\xff"'
                            elif kind == 'collision':
                                # LLD declarations keep quotes, so the bare
                                # declaration must win over the quoted decoy.
                                quoted_offset = b'0' if partial else b'0x200000'
                                declarations = (b'MEMORY { ram : ORIGIN = base + bias, LENGTH = extent '
                                                b'"ram" : ORIGIN = base + ' + quoted_offset + b', LENGTH = extent + 4096 } ')
                                target = b'ram'
                            selector = name if kind == 'missing' else target
                            query_address = b'0 ' if partial else b''
                            alignment = b'' if partial else b'ALIGN(4096) '
                            script = (prefix + declarations + b'SECTIONS { .text : { *(.text) } >' + selector +
                                      b' .query ' + query_address + b': ' + alignment +
                                      b'{ query = .; QUAD(ORIGIN(' + target + b')); QUAD(LENGTH(' + target +
                                      b')); } >' + selector + b' /DISCARD/ : { *(.data) *(.bss) } }')
                            expected = base + delta
                            if kind == 'collision' and mode == 'gnu':
                                expected = base + (0 if partial else 0x200000)
                            query_extent = extent + (4096 if kind == 'collision' and mode == 'gnu' else 0)
                            if kind == 'missing' and mode == 'gnu':
                                expected, query_extent = 0, -1
                            assembly = ('.globl _start\n.text\n_start:\n'
                                        ' mov query(%rip),%rax\n'
                                        f' cmp ${expected},%rax\n jne .Lbad\n'
                                        ' mov query+8(%rip),%rax\n'
                                        f' cmp ${query_extent},%rax\n jne .Lbad\n'
                                        ' mov $7,%edi\n jmp .Lexit\n.Lbad: mov $11,%edi\n'
                                        '.Lexit: mov $60,%eax\n syscall\n')
                            # case() performs generic partial literal rewriting;
                            # this fixture already models partial addresses.
                            label = f'{kind}-{name.hex()}-{bias}-{extent}'
                            item = dict(suite='dynamic', label=label, script=script, mode=mode,
                                        route=route, partial=partial, assembly=assembly,
                                        expected_accept=mode == 'gnu' or kind == 'collision' or (name == b'ram' and kind in ['symbol', 'query', 'alias']))
                            if mode == 'gnu' and kind == 'missing':
                                item['expected_warning'] = 'not declared'
                            yield item
    # Attribute predicates must still choose the correct region when MEMORY
    # fields depend on earlier assignments instead of literal addresses.
    path = ROOT / 'scripts/results/correctness-memory-attributes-2026-10-26/matrix.json.gz'
    for row in json.loads(gzip.decompress(path.read_bytes()))['rows']:
        if row['attribute'] not in ['w', 'r!w', 'r!w!x', 'r!!w']:
            continue
        for route in ['direct', 'include']:
            script = ('codebase = 0x400000; firstbase = 0x500000; fallbackbase = 0x600000; '
                      'span = 0x10000;\n' + row['script'])
            for literal, expression in [('0x400000', 'codebase'), ('0x500000', 'firstbase'),
                                        ('0x600000', 'fallbackbase')]:
                script = script.replace('ORIGIN = ' + literal, 'ORIGIN = ' + expression)
            script = script.replace('LENGTH = 0x10000', 'LENGTH = span')
            yield case('dynamic', f"attrs-{row['kind']}-{row['attribute']}-{row['explicit']}",
                       script, row['mode'], route, assembly=row['assembly'])


def missing_phases():
    for mode in ['gnu', 'lld']:
        for route in ['direct', 'include']:
            for partial in [False, True]:
                for label in ['selector', 'load-selector', 'selector-alias', 'fill-alias',
                              'fill-redeclare', 'query-alias', 'field-alias', 'untaken-fill-alias',
                              'alias-before-selector', 'lazy-query', 'lazy-field']:
                    missing = b'"absent\xff"'
                    code_region = b'MEMORY { code (rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 } '
                    origin, extent = 0, -1
                    if label == 'load-selector':
                        text_trailer = b'AT>' + missing
                    elif label in ['selector', 'selector-alias', 'alias-before-selector']:
                        text_trailer = b'>' + missing
                    else:
                        text_trailer = b'>code'
                    body = b'*(.text) '
                    if label in ['fill-alias', 'fill-redeclare']:
                        body += b'FILL(ORIGIN(' + missing + b') + LENGTH(' + missing + b')) '
                    elif label == 'untaken-fill-alias':
                        body += b'FILL(0 ? ORIGIN(' + missing + b') : 0) '
                    query_name = b'alias' if label in ['selector-alias', 'fill-alias'] else missing
                    layout = (b'SECTIONS { .text 0x400000 : { ' + body + b' } ' + text_trailer +
                              b' .query 0x401000 : { query = .; QUAD(ORIGIN(' + query_name +
                              b')); QUAD(LENGTH(' + query_name + b')); } >code /DISCARD/ : { *(.data .bss) } } ')
                    tail = b''
                    if label in ['selector-alias', 'fill-alias', 'query-alias', 'field-alias', 'untaken-fill-alias']:
                        tail = b'REGION_ALIAS("alias", ' + missing + b') '
                    if label == 'fill-redeclare':
                        tail = b'MEMORY { ' + missing + b' : ORIGIN = 0x600000, LENGTH = 0x20000 } '
                        origin, extent = 0x600000, 0x20000
                    if label == 'alias-before-selector':
                        code_region += b'REGION_ALIAS("alias", ' + missing + b') '
                    elif label in ['field-alias', 'lazy-field']:
                        code_region = (b'MEMORY { code (rwx) : ORIGIN = ORIGIN(' + missing +
                                       b') + 0x400000, LENGTH = 0x10000 } ')
                    script = code_region + layout + tail
                    assembly = ('.globl _start\n.text\n_start:\n mov query(%rip),%rax\n'
                                f' cmp ${origin},%rax\n jne .Lbad\n mov query+8(%rip),%rax\n'
                                f' cmp ${extent},%rax\n jne .Lbad\n mov $7,%edi\n jmp .Lexit\n'
                                '.Lbad: mov $11,%edi\n.Lexit: mov $60,%eax\n syscall\n')
                    if partial:
                        script = script.replace(b'0x401000', b'0')
                    item = case('phases', label, script, mode, route, partial, assembly)
                    item['expected_accept'] = mode == 'gnu' and label in ['selector', 'load-selector', 'selector-alias', 'fill-alias', 'fill-redeclare', 'lazy-query', 'lazy-field']
                    if item['expected_accept']:
                        item['expected_warning'] = 'not declared'
                    yield item


def widths():
    for bits in [32, 64]:
        assembly = ('.global _start\n.text\n_start: mov $7,%ebx; mov $1,%eax; int $0x80\n'
                    if bits == 32 else ENTRY)
        for mode in ['gnu', 'lld']:
            for context in ['lazy', 'selector-alias', 'fill-alias', 'explicit-max']:
                for route in ['direct', 'include']:
                    for partial in [False, True]:
                        prefix, body, trailer, tail, name = '', '*(.text)', '', '', 'missing'
                        if context == 'selector-alias':
                            trailer, tail, name = '>missing', 'REGION_ALIAS("a", missing)', 'a'
                        elif context == 'fill-alias':
                            body += ' FILL(ORIGIN(missing))'
                            tail, name = 'REGION_ALIAS("a", missing)', 'a'
                        elif context == 'explicit-max':
                            prefix = 'MEMORY { missing : ORIGIN = 0, LENGTH = 0xffffffffffffffff }'
                            trailer = '>missing'
                        query_trailer = '' if context == 'lazy' else '>missing'
                        script = (prefix + ' SECTIONS { .text 0x400000 : { ' + body + ' } ' + trailer +
                                  ' .query 0x401000 : { QUAD(ORIGIN(' + name + ')); QUAD(LENGTH(' + name +
                                  ')); } ' + query_trailer + ' /DISCARD/ : { *(.data .bss) } } ' + tail)
                        if partial:
                            script = script.replace('0x401000', '0')
                        item = case('widths', f'{bits}-{context}', script, mode, route, partial, assembly)
                        item.update(bits=bits, expected_accept=mode == 'gnu' or context == 'explicit-max',
                                    expected_query=[0, 0xffffffffffffffff])
                        if mode == 'gnu' and context != 'explicit-max':
                            item['expected_warning'] = 'not declared'
                        yield item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--build-source')
    parser.add_argument('--suite', choices=['grammar', 'names', 'attributes', 'dynamic', 'phases', 'punctuation', 'widths', 'all'], default='all')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    candidate = args.bald.resolve() if args.bald else None
    refs = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    report = {'recording_source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'attribute_fixture_sha256': digest((ROOT / 'scripts/results/correctness-memory-attributes-2026-10-26/matrix.json.gz').read_bytes()),
              'source': args.build_source, 'candidate_sha256': digest(candidate.read_bytes()) if candidate else None,
              'harness_sha256': digest(Path(__file__).read_bytes()), 'references': {}, 'rows': []}
    for mode, path in refs.items():
        report['references'][mode] = {'path': str(path), 'sha256': digest(path.read_bytes()),
                                      'version': run([path, '--version'], ROOT)['stdout'].splitlines()[0]}
    generators = {'grammar': grammar, 'names': names, 'attributes': attributes, 'dynamic': dynamic, 'phases': missing_phases, 'punctuation': punctuation, 'widths': widths}
    with tempfile.TemporaryDirectory(prefix='bald-memory-contracts-') as directory:
        work = Path(directory)
        if candidate:
            for mode, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
                (work / name).symlink_to(candidate)
        assembly = None
        for family, generate in generators.items():
            if args.suite not in ['all', family]:
                continue
            for item in generate():
                if assembly != (item['assembly'], item.get('bits', 64)):
                    assembly = (item['assembly'], item.get('bits', 64))
                    (work / 'entry.s').write_text(assembly[0])
                    assert run(['as', '--' + str(assembly[1]), work / 'entry.s', '-o', work / 'entry.o'], work)['status'] == 0
                (work / 'included.ld').write_bytes(item['script'])
                source = item['script'] if item['route'] == 'direct' else b'INCLUDE "included.ld"'
                (work / 'layout.ld').write_bytes(source)
                row = {key: value for key, value in item.items() if key != 'script'}
                row.update(script_hex=source.hex(), included_script_hex=item['script'].hex())
                row['errors'] = []
                actors = [('reference', refs[item['mode']])]
                if candidate:
                    actors += [('fresh', work / ('ld' if item['mode'] == 'gnu' else 'ld.lld')),
                               ('retained', work / ('ld' if item['mode'] == 'gnu' else 'ld.lld'))]
                images = {}
                for actor, linker in actors:
                    image = work / (actor + '.elf')
                    if actor != 'retained':
                        image.unlink(missing_ok=True)
                    previous = image.read_bytes() if image.exists() else None
                    limits = ['--no-fork', '--threads=1'] if actor != 'reference' else (['--threads=1'] if item['mode'] == 'lld' else [])
                    target = ['-m', 'elf_i386'] if item.get('bits', 64) == 32 else []
                    command = [linker] + limits + target + (['-r'] if item['partial'] else []) + ['-T', 'layout.ld', 'entry.o', '-o', image]
                    linked = run(command, work)
                    if actor == 'reference' and 'expected_accept' in item and (linked['status'] == 0) != item['expected_accept']:
                        row['errors'].append('reference fixture has unexpected acceptance')
                    linked['previous_sha256'] = digest(previous) if previous is not None else None
                    linked['output_exists'] = image.exists()
                    if linked['status'] == 0:
                        if 'expected_warning' in item and item['expected_warning'] not in linked['stderr']:
                            row['errors'].append(actor + ': missing expected warning')
                        images[actor] = image.read_bytes()
                        linked['sha256'] = digest(images[actor])
                        linked['elf'] = elf(images[actor])
                        assert linked['elf']['type'] == (1 if item['partial'] else 2)
                        if 'expected_query' in item and list(struct.unpack('<QQ', bytes.fromhex(linked['elf']['sections']['.query']['bytes']))) != item['expected_query']:
                            row['errors'].append(actor + ': unexpected exact QUAD values')
                        if not item['partial'] and item.get('bits', 64) == 64:
                            linked['native_exit'] = run([image], work)['status']
                            if linked['native_exit'] != 7:
                                row['errors'].append(actor + ': native execution did not return 7')
                    else:
                        if not linked['stderr']:
                            row['errors'].append(actor + ': missing failure diagnostic')
                        unchanged = (image.read_bytes() if image.exists() else None) == previous
                        linked['failed_output_unchanged'] = unchanged
                        if not unchanged:
                            row['errors'].append(actor + ': failed link changed output')
                    row[actor] = linked
                if candidate:
                    reference = row['reference']
                    for actor in ['fresh', 'retained']:
                        actual = row[actor]
                        if (reference['status'] == 0, reference.get('elf'), reference.get('native_exit')) != (actual['status'] == 0, actual.get('elf'), actual.get('native_exit')):
                            row['errors'].append(actor + ': differs from reference acceptance/artifact/native result')
                    if 'fresh' in images and 'retained' in images and images['fresh'] != images['retained']:
                        row['errors'].append('fresh and retained bytes differ')
                row['matches'] = not row['errors']
                report['rows'].append(row)
    report['cases'] = len(report['rows'])
    report['mismatches'] = sum(not row['matches'] for row in report['rows'])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ['cases', 'mismatches', 'candidate_sha256']}))
    for row in report['rows']:
        if not row['matches']:
            print(row['suite'], row['mode'], row['route'], row['partial'], row['label'], row['errors'])
    raise SystemExit(bool(report['mismatches']))


if __name__ == '__main__':
    main()
