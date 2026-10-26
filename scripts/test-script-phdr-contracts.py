#!/usr/bin/env python3
"""Qualify PHDR option phases, names, membership and retained ELF32/64 headers."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess

from reference_lld import reference_lld


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cache=True, timeout=120):
    command = list(map(str, command))
    env = os.environ.copy()
    if cache:
        env.pop('BALD_CACHE', None)
    else:
        env['BALD_CACHE'] = '0'
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {'command': command, 'status': None, 'timeout_seconds': timeout}
    except OSError as error:
        return {'command': command, 'status': None, 'os_error': str(error), 'errno': error.errno}
    return {'command': command, 'cache_mode': 'default-output' if cache else 'disabled', 'status': result.returncode,
            'stdout': result.stdout.decode(errors='replace'),
            'stderr': result.stderr.decode(errors='replace')}


def decode(path):
    data = path.read_bytes()
    assert data[:4] == b'\x7fELF' and data[5] == 1
    elf64 = data[4] == 2
    if elf64:
        entry, phoff, shoff = struct.unpack_from('<QQQ', data, 24)
        ehsize, phsize, phnum, shsize, shnum, shstr = struct.unpack_from('<HHHHHH', data, 52)
        phformat, shformat = '<IIQQQQQQ', '<IIQQQQIIQQ'
    else:
        entry, phoff, shoff = struct.unpack_from('<III', data, 24)
        ehsize, phsize, phnum, shsize, shnum, shstr = struct.unpack_from('<HHHHHH', data, 40)
        phformat, shformat = '<IIIIIIII', '<IIIIIIIIII'
    headers = []
    for index in range(phnum):
        header = struct.unpack_from(phformat, data, phoff + index * phsize)
        if not elf64:
            typ, offset, vaddr, paddr, filesz, memsz, flags, align = header
            header = (typ, flags, offset, vaddr, paddr, filesz, memsz, align)
        headers.append(dict(zip(('type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz', 'memsz', 'align'), header)))
    sections = [struct.unpack_from(shformat, data, shoff + index * shsize) for index in range(shnum)]
    names = sections[shstr]
    strings = data[names[4]:names[4] + names[5]]
    text = next(h for h in sections if strings[h[0]:].split(b'\0', 1)[0] == b'.text')
    loads = []
    raw_load_hashes = []
    # Section-table location/count/index are non-allocated metadata choices.
    # Preserve raw hashes separately; PHDR fields and all code/data stay exact.
    ignored_header_bytes = [(40, 48), (60, 64)] if elf64 else [(32, 36), (48, 52)]
    for header in headers:
        if header['type'] != 1:
            continue
        payload = data[header['offset']:header['offset'] + header['filesz']]
        assert len(payload) == header['filesz'], header
        raw_load_hashes.append(hashlib.sha256(payload).hexdigest())
        overlaps = any(max(start, header['offset']) < min(end, header['offset'] + header['filesz'])
                       for start, end in ignored_header_bytes)
        compared_payload = bytearray(payload) if overlaps else payload
        for start, end in ignored_header_bytes:
            for position in range(max(start, header['offset']), min(end, header['offset'] + header['filesz'])):
                compared_payload[position - header['offset']] = 0
        loads.append({'header': header, 'file_bytes_sha256': hashlib.sha256(compared_payload).hexdigest(),
                      'all_zero': not any(payload)})
    mapped = next((h for h in reversed(headers) if h['type'] == 1 and h['vaddr'] <= entry < h['vaddr'] + h['filesz']), None)
    entry_bytes = None
    if mapped:
        at = mapped['offset'] + entry - mapped['vaddr']
        entry_bytes = data[at:at + 12].hex()
    return {'class': data[4], 'type_machine': list(struct.unpack_from('<HH', data, 16)),
            'entry': entry, 'ehsize': ehsize, 'phentsize': phsize, 'phnum': phnum,
            'headers': headers, 'loads': loads, 'raw_load_hashes': raw_load_hashes, 'entry_bytes': entry_bytes,
            'text_addr': text[3], 'text_bytes': data[text[4]:text[4] + text[5]].hex()}


def cases():
    # Every operand comes from an existing bounded backlog contract. The
    # auxiliary NULL header isolates AT evaluation from the LOAD's geometry.
    flags = ['5', '4', '4 | DEFINED(_start)', 'permission', '5 | (_start & 0)',
             '5 | (missing & 0)', '. == 0 ? 5 : 4', '5 | ((. >> 20) & 2)',
             '5 | ((ADDR(.text) >> 20) & 2)', '5 | ((LOADADDR(.text) >> 20) & 2)',
             '5 | (SIZEOF(.text) >> 2)', '5 | (ALIGNOF(.text) >> 1)',
             'chosen', 'DEFINED(chosen) ? 5 : 4', '1 ? 5 : missing',
             'ORIGIN(FLASH) == 0x800000 ? 5 : 6', 'LENGTH(alias) == 0x10000 ? 5 : 6']
    at = ['0', '.', 'ADDR(.text)', 'LOADADDR(.text)', 'SIZEOF(.text)',
          'ALIGNOF(.text)', 'SIZEOF_HEADERS', 'chosen', 'missing',
          '0 ? missing : 0x800000', '1 ? 0x800000 : .',
          'CONSTANT(MAXPAGESIZE)', 'ORIGIN(FLASH)', '0x800000 + LENGTH(alias)',
          '0x800000 + ADDR(.text)', '0x800000 + SIZEOF_HEADERS']
    result = []
    for expr in flags:
        result.append({'family': 'flags', 'label': expr,
                       'declarations': f'text PT_LOAD FLAGS({expr});'.encode(), 'tags': b':text', 'with_memory': expr == '5'})
    for expr in at:
        result.append({'family': 'at', 'label': expr,
                       'declarations': f'text PT_LOAD FLAGS(5); meta PT_NULL AT({expr}) FLAGS(4);'.encode(), 'tags': b':text :meta',
                       'with_memory': expr == '0 ? missing : 0x800000'})
    for expr in ['0', '.', 'ADDR(.text)', '0x800000', 'ORIGIN(alias)']:
        result.append({'family': 'load-at', 'label': expr,
                       'declarations': f'text PT_LOAD AT({expr}) FLAGS(5);'.encode(), 'tags': b':text'})
    for declarations, tags in [
        (b'text PT_LOAD FLAGS(5);', b':text'),
        (b'text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7);', b':text'),
        (b'text PT_LOAD FLAGS(5); text PT_LOAD FLAGS(7); text PT_LOAD FLAGS(5);', b':text'),
        (b'text PT_LOAD FLAGS(5); other PT_LOAD FLAGS(7);', b':text'),
        (b'text PT_LOAD FLAGS(5); other PT_LOAD FLAGS(7);', b':text :other'),
    ]:
        entry = {'family': 'membership', 'label': declarations.decode() + tags.decode(),
                 'declarations': declarations, 'tags': tags}
        entry['positional_control'] = tags == b':text' and declarations.count(b'text PT_LOAD') <= 2
        if declarations.count(b'text PT_LOAD') == 2:
            entry['edit_declarations'] = declarations + b' text PT_LOAD FLAGS(5);'
        if b'other PT_LOAD' in declarations and tags == b':text':
            entry['extra_on_edit'] = True
        result.append(entry)
    for name in [b'text', b'text_\xff', b'text_\xfe', b'text_\xc3', 'text_é'.encode(), 'text_�'.encode()]:
        for quoted_decl, quoted_ref in [(False, False), (False, True), (True, False), (True, True)]:
            # Non-ASCII identities use the backlog's quoted-name contract.
            if any(byte >= 128 for byte in name) and not (quoted_decl and quoted_ref):
                continue
            declaration = b'"' + name + b'"' if quoted_decl else name
            reference = b'"' + name + b'"' if quoted_ref else name
            result.append({'family': 'names', 'label': name.hex() + f'-decl{quoted_decl}-ref{quoted_ref}',
                           'declarations': declaration + b' PT_LOAD FLAGS(5);', 'tags': b':' + reference})
    for raw in [b'text_\xff', b'text_\xc3']:
        result.append({'family': 'decoy', 'label': raw.hex(),
                       'declarations': b'"' + raw + b'" PT_LOAD FLAGS(5); "text_\xef\xbf\xbd" PT_LOAD FLAGS(7);',
                       'tags': b':"' + raw + b'"', 'edit_tags': b':"text_\xef\xbf\xbd"'})
    result.append({'family': 'quoted-collision', 'label': 'unquoted-and-quoted',
                   'declarations': b'text PT_LOAD FLAGS(5); "text" PT_LOAD FLAGS(7);', 'tags': b':text'})
    for options in [
        'FLAGS(5) FLAGS(4)', 'FLAGS(4) FLAGS(5)',
        'FLAGS(5) FLAGS(5)', 'FLAGS(5) FLAGS(4) FLAGS(7)',
        'FLAGS(5) AT(0x800000) FLAGS(7) AT(0x900000) FLAGS(5)',
        'FLAGS(5) FLAGS(missing)', 'FLAGS(missing) FLAGS(5)',
        'FLAGS(5) FLAGS(ORIGIN(missing))',
        'FLAGS(ORIGIN(missing)) FLAGS(5)',
        'FLAGS(5) FLAGS(1 / 0)', 'FLAGS(1 / 0) FLAGS(5)',
        'FLAGS(5) FLAGS(0 ? 1 / 0 : 4)',
        'FLAGS(5) FLAGS(1 / (chosen - 5))',
        'FLAGS(0 ? missing : 5) FLAGS(5)',
    ]:
        result.append(dict(family='precedence', label=options,
                           declarations=f'text PT_LOAD {options};'.encode(), tags=b':text'))
    for options in [
        'AT(0x800000) AT(0x900000)', 'AT(0x900000) AT(0x800000)',
        'AT(0x800000) AT(0x800000)', 'AT(0x800000) AT(0x900000) AT(0xa00000)',
        'AT(0x800000) FLAGS(5) AT(0x900000) FLAGS(4)',
        'AT(0x800000) AT(missing)', 'AT(missing) AT(0x800000)',
        'AT(0x800000) AT(ORIGIN(missing))',
        'AT(ORIGIN(missing)) AT(0x800000)',
        'AT(0x800000) AT(1 / 0)', 'AT(1 / 0) AT(0x800000)',
        'AT(0x800000) AT(0 ? 1 / 0 : 4)',
        'AT(0x800000) AT(1 / (chosen - 5))',
    ]:
        result.append(dict(family='precedence', label=options,
                           declarations=f'text PT_LOAD FLAGS(5); meta PT_NULL FLAGS(4) {options};'.encode(),
                           tags=b':text :meta'))
    for option in ['AT', 'FLAGS']:
        for expression in ['ORIGIN(missing)', 'LENGTH(missing)', '1 ? 5 : ORIGIN(missing)',
                           'ORIGIN(alias)', 'LENGTH(FLASH)',
                           'ORIGIN(FLASH) + LENGTH(alias)',
                           'ORIGIN(FLASH) == 0x800000 ? 5 : 7']:
            declarations = f'text PT_LOAD FLAGS(5); meta PT_NULL {option}({expression}) FLAGS(5);'
            if option == 'FLAGS':
                declarations = f'text PT_LOAD FLAGS(5); meta PT_NULL FLAGS({expression});'
            result.append(dict(family='regions', label=f'{option}({expression})',
                               declarations=declarations.encode(), tags=b':text :meta',
                               with_memory=True, region_edit=True))
    for declarations, tags in [
        (b'text PT_LOAD FLAGS(5); text PT_NOTE FLAGS(4);', b':text'),
        (b'text PT_LOAD FLAGS(5); text PT_NOTE FLAGS(4); text PT_LOAD FLAGS(7);', b':text'),
        (b'text PT_LOAD FLAGS(5); unused PT_LOAD FILEHDR PHDRS FLAGS(4);', b':text'),
        (b'text PT_LOAD FLAGS(5); unused PT_LOAD AT(0x800000) FLAGS(7);', b':text'),
        (b'text PT_LOAD FLAGS(5); unused PT_LOAD FLAGS(7);', b':text'),
    ]:
        result.append(dict(family='membership-extra', label=declarations.decode(),
                           declarations=declarations, tags=tags, inherited_extra=True))
    for option in ['AT(ORIGIN(FLASH))', 'FLAGS(LENGTH(alias))',
                   'FLAGS(0 ? ORIGIN(FLASH) : 5)', 'AT(ORIGIN(FLASH)) AT(5)']:
        for memory_order in ['after', 'redeclared']:
            result.append(dict(family='region-order', label=f'{option}-{memory_order}',
                               declarations=f'text PT_LOAD FLAGS(5); meta PT_NULL {option};'.encode(),
                               tags=b':text :meta', with_memory=True, memory_order=memory_order))
    for name in [b'text,aux', b'text:aux', b'text=aux']:
        for quoted_ref in [False, True]:
            reference = b'"' + name + b'"' if quoted_ref else name
            result.append(dict(family='names', label=name.hex() + f'-declTrue-ref{quoted_ref}',
                               declarations=b'"' + name + b'" PT_LOAD FLAGS(5);', tags=b':' + reference))
    for expression in ['0x100000000', '0xffffffffffffffff']:
        result.append(dict(family='width', label=expression,
                           declarations=f'text PT_LOAD FLAGS(5); meta PT_NULL AT({expression}) FLAGS(4);'.encode(),
                           tags=b':text :meta'))
    for consumer in ['AT', 'FLAGS']:
        for query in ['ADDR', 'LOADADDR', 'SIZEOF', 'ALIGNOF']:
            expression = f'5 | {query}(.missing)'
            permissions = 'FLAGS(4) ' if consumer == 'AT' else ''
            result.append(dict(family='missing-sections', label=f'{consumer}({expression})',
                               declarations=f'text PT_LOAD FLAGS(5); meta PT_NULL {permissions}{consumer}({expression});'.encode(),
                               tags=b':text :meta'))
    for forced in [False, True]:
        for family, expression in [('FLAGS', 'permission'), ('FLAGS', '4 | DEFINED(permission)'),
                                   ('AT', 'permission')]:
            declarations = (f'text PT_LOAD FLAGS({expression});' if family == 'FLAGS' else
                            f'text PT_LOAD FLAGS(5); meta PT_NULL FLAGS(4) AT({expression});')
            result.append(dict(family='archive', label=f'{family}({expression})-forced{forced}',
                               declarations=declarations.encode(), tags=b':text' if family == 'FLAGS' else b':text :meta',
                               archive=True, force_archive=forced))
    return result


def execute(linker, image, script, obj, bits, cache=True, route="direct", frontend="gnu", candidate=False):
    command = [linker, '-m', 'elf_x86_64' if bits == 64 else 'elf_i386', '--build-id=none']
    if candidate:
        command += ['--no-fork', '--threads=1']
    elif frontend == 'lld':
        command += ['--threads=1']
    objects = obj if isinstance(obj, list) else [obj]
    command += [script, *objects] if route == 'positional' else ['-T', script, *objects]
    command += ['-o', image]
    prior = digest(image) if image.exists() else None
    record = run(command, cache=cache)
    record['prior_sha256'] = prior
    record['output_exists'] = image.exists()
    if record['status'] != 0:
        record['after_sha256'] = digest(image) if image.exists() else None
        record['stale_preserved'] = prior is not None and record['after_sha256'] == prior
    if record['status'] == 0:
        try:
            record['sha256'] = digest(image)
            record['elf'] = decode(image)
        except Exception as error:
            record['inspection_error'] = repr(error)
            return record
        emulator = os.environ.get('BALD_TEST_I386_QEMU') if bits == 32 else None
        record['execution_kind'] = 'qemu-i386' if emulator else 'host-native'
        record['native'] = run([emulator, image] if emulator else [image], timeout=5)
        expected = 'bf07000000b83c0000000f05' if bits == 64 else 'bb07000000b801000000cd80'
        record['input_code_matches'] = record['elf']['text_bytes'] == expected
    return record


def comparable_elf(elf):
    if elf is None:
        return None
    return {key: value for key, value in elf.items() if key != 'raw_load_hashes'}


def comparison(reference, candidate):
    if reference['status'] is None or candidate['status'] is None:
        return False
    if reference['status'] < 0 or candidate['status'] < 0:
        return False
    if (reference['status'] == 0) != (candidate['status'] == 0):
        return False
    if reference['status'] != 0:
        return not reference['output_exists'] and (not candidate['output_exists'] or candidate.get('stale_preserved', False))
    return (reference.get('input_code_matches') and candidate.get('input_code_matches') and
            comparable_elf(reference.get('elf')) == comparable_elf(candidate.get('elf')) and
            reference.get('native', {}).get('status') is not None and
            reference.get('native', {}).get('status') == candidate.get('native', {}).get('status'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--reference-expectations', type=Path,
                        default=Path(__file__).parent / 'results/correctness-phdr-all-open-repair-2026-10-26/reference-expectations.json.gz')
    parser.add_argument('--family', choices=['all', 'flags', 'at', 'load-at', 'membership', 'names', 'decoy', 'quoted-collision', 'precedence', 'regions', 'membership-extra', 'archive', 'region-order', 'missing-sections', 'width'], default='all')
    parser.add_argument('--limit', type=int)
    parser.add_argument('--positional-only', action='store_true', help='run only the twelve bounded PHDR positional controls')
    parser.add_argument('--self-reference', action='store_true', help='validate the comparator against each reference itself')
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'reproducer.py').write_bytes(Path(__file__).read_bytes())
    binary = args.bald.resolve()
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    candidates = {}
    for frontend, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        candidates[frontend] = out / name
        candidates[frontend].unlink(missing_ok=True)
        candidates[frontend].symlink_to(binary)
    expected_record = json.loads(gzip.decompress(args.reference_expectations.read_bytes()))
    for frontend, tool in references.items():
        assert digest(tool) == expected_record['references'][frontend]['sha256'], 'reference tool differs from the frozen acceptance oracle'
    rows = []
    selected = [case for case in cases() if args.family in ['all', case['family']]]
    if args.limit:
        selected = selected[:args.limit]
    metadata = {'source_commit': args.source_commit, 'candidate': str(binary),
                'candidate_sha256': digest(binary), 'positional_only': args.positional_only, 'self_reference': args.self_reference, 'reproducer_sha256': digest(Path(__file__)), 'reference_expectations_sha256': digest(args.reference_expectations),
                'references': {name: {'path': str(path), 'sha256': digest(path),
                                     'version': run([path, '--version'])} for name, path in references.items()}}
    emulator = os.environ.get('BALD_TEST_I386_QEMU')
    if emulator:
        metadata['i386_emulator'] = {'path': emulator, 'sha256': digest(emulator), 'version': run([emulator, '--version'])}
    for bits in [64, 32]:
        assembly = ('.global _start\n.global permission\n.set permission,5\n.text\n.p2align 2\n_start:\n' +
                    ('mov $7,%edi; mov $60,%eax; syscall\n' if bits == 64 else 'mov $7,%ebx; mov $1,%eax; int $0x80\n') +
                    '.section .note.GNU-stack,"",@progbits\n')
        asm, obj = out / f'entry-{bits}.s', out / f'entry-{bits}.o'
        asm.write_text(assembly)
        compiled = run(['as', '--64' if bits == 64 else '--32', '-o', obj, asm])
        assert compiled['status'] == 0, compiled
        metadata[f'input{bits}'] = {'assembly': assembly, 'compile': compiled, 'object_sha256': digest(obj)}
        plain_asm, plain_obj = out / f'plain-{bits}.s', out / f'plain-{bits}.o'
        plain_asm.write_text(assembly.replace('.global permission\n.set permission,5\n', ''))
        assert run(['as', '--64' if bits == 64 else '--32', '-o', plain_obj, plain_asm])['status'] == 0
        member_asm, member_obj = out / f'permission-{bits}.s', out / f'permission-{bits}.o'
        member_asm.write_text('.global permission\n.set permission,5\n')
        assert run(['as', '--64' if bits == 64 else '--32', '-o', member_obj, member_asm])['status'] == 0
        archive = out / f'permission-{bits}.a'
        archive.unlink(missing_ok=True)
        assert run(['ar', 'crs', archive, member_obj])['status'] == 0
        metadata[f'archive{bits}'] = dict(assembly=member_asm.read_text(), sha256=digest(archive),
                                        plain_object_sha256=digest(plain_obj))
        for frontend in references:
            for route in (['positional'] if args.positional_only else ['direct', 'include', 'positional']):
                for order in (['before'] if route == 'positional' else ['before', 'after']):
                    for case in selected:
                        if route == 'positional' and not case.get('positional_control'):
                            continue
                        directory = out / f'case-{len(rows):04d}'
                        directory.mkdir(exist_ok=True)
                        script, included = directory / 'layout.ld', directory / 'phdrs.ld'
                        phdrs = b'PHDRS { ' + case['declarations'] + b' }\n'
                        included.write_bytes(phdrs)
                        directive = phdrs if route != 'include' else b'INCLUDE "' + os.fsencode(included) + b'"\n'
                        prefix = b'ENTRY(_start) chosen = 5;\n'
                        if case.get('force_archive'):
                            prefix += b'EXTERN(permission)\n'
                        case_inputs = [plain_obj, archive] if case.get('archive') else obj
                        if case.get('with_memory') or b'ORIGIN(' in phdrs or b'LENGTH(' in phdrs:
                            prefix += (b'MEMORY { ROM (rwx) : ORIGIN = 0x400000, LENGTH = 0x400000\n'
                                       b'FLASH : ORIGIN = 0x800000, LENGTH = 0x10000 }\n'
                                       b'REGION_ALIAS("alias", FLASH)\n')
                        row = {'class': bits, 'frontend': frontend, 'route': route, 'order': order,
                               'family': case['family'], 'label': case['label'], 'included_hex': phdrs.hex(), 'states': []}
                        image = directory / 'candidate'
                        for state, vma in [('initial', 0x400000), ('edit', 0x600000), ('restored', 0x400000)]:
                            tags = case.get('edit_tags', case['tags']) if state == 'edit' else case['tags']
                            declarations = case.get('edit_declarations', case['declarations']) if state == 'edit' else case['declarations']
                            phdrs = b'PHDRS { ' + declarations + b' }\n'
                            included.write_bytes(phdrs)
                            directive = phdrs if route != 'include' else b'INCLUDE "' + os.fsencode(included) + b'"\n'
                            extra = (b'.extra ' + hex(vma + 0x1000).encode() + b' : { BYTE(31) } :other'
                                     if state == 'edit' and case.get('extra_on_edit') else b'')
                            layout = b'SECTIONS { .text ' + hex(vma).encode() + b' : { *(.text) } ' + tags + b' ' + extra + b' }\n'
                            if case.get('inherited_extra'):
                                layout = layout.replace(b' }\n', b' .extra : { BYTE(31) } }\n')
                            state_prefix = prefix
                            if case.get('region_edit') and state == 'edit':
                                state_prefix = state_prefix.replace(b'ORIGIN = 0x800000, LENGTH = 0x10000',
                                                                    b'ORIGIN = (chosen * 0x200000), LENGTH = 0x20000')
                            if case.get('memory_order') == 'after':
                                start = state_prefix.index(b'MEMORY')
                                memory = state_prefix[start:]
                                state_prefix = state_prefix[:start]
                                text = state_prefix + (directive + memory + layout if order == 'before' else layout + directive + memory)
                            else:
                                if case.get('memory_order') == 'redeclared':
                                    state_prefix += b'MEMORY { FLASH : ORIGIN = 0x900000, LENGTH = 0x20000 }\n'
                                text = state_prefix + (directive + layout if order == 'before' else layout + directive)
                            script.write_bytes(text)
                            reference = directory / 'reference'
                            reference.unlink(missing_ok=True)
                            ref = execute(references[frontend], reference, script, case_inputs, bits, route=route, frontend=frontend)
                            candidate_tool = references[frontend] if args.self_reference else candidates[frontend]
                            candidate = execute(candidate_tool, image, script, case_inputs, bits, route=route, frontend=frontend, candidate=not args.self_reference)
                            fresh = directory / 'fresh'
                            fresh.unlink(missing_ok=True)
                            cache = Path(str(fresh) + '.bald-cache')
                            if cache.exists():
                                if cache.is_dir(): shutil.rmtree(cache)
                                else: cache.unlink()
                            fresh_record = execute(candidate_tool, fresh, script, case_inputs, bits, cache=False, route=route, frontend=frontend, candidate=not args.self_reference)
                            fresh_matches = (fresh_record['status'] is not None and fresh_record['status'] >= 0 and candidate['status'] is not None and
                                             (fresh_record['status'] == 0) == (candidate['status'] == 0) and
                                             ((candidate['status'] == 0 and fresh_record.get('sha256') == candidate.get('sha256')) or
                                              (candidate['status'] != 0 and not fresh_record['output_exists'] and
                                               (not candidate['output_exists'] or candidate.get('stale_preserved', False)))))
                            positive_control = (case['family'] in ['membership', 'quoted-collision'] or
                                                (case['family'] == 'names' and (frontend == 'gnu' or '-declFalse' in case['label'])) or
                                                (case['family'] == 'decoy' and frontend == 'gnu') or
                                                (case['family'] in ['flags', 'at', 'load-at'] and case['label'] in ['0', '4', '5', '0x800000']))
                            expected_key = json.dumps([row[k] for k in ['class', 'frontend', 'route', 'order', 'family', 'label']] + [state], separators=(',', ':'))
                            expected_acceptance = expected_record['accepted'][expected_key]
                            reference_control_valid = ((not positive_control or ref['status'] == 0) and
                                                       ref['status'] is not None and ref['status'] >= 0 and
                                                       (ref['status'] == 0) == expected_acceptance)
                            matches = comparison(ref, candidate) and fresh_matches and reference_control_valid
                            row['states'].append({'state': state, 'script_hex': text.hex(), 'included_hex': phdrs.hex(), 'reference': ref,
                                                  'candidate': candidate, 'fresh': fresh_record,
                                                  'retained_cache_exists': Path(str(image) + '.bald-cache').exists(),
                                                  'fresh_matches': fresh_matches, 'reference_control_valid': reference_control_valid, 'expected_reference_acceptance': expected_acceptance, 'matches': matches})
                        row['matches'] = all(state['matches'] for state in row['states'])
                        rows.append(row)
                        if not row['matches']:
                            print('MISMATCH', len(rows) - 1, bits, frontend, route, order, case['family'], case['label'], flush=True)
    metadata.update(cases=rows, case_count=len(rows), state_pairs=3 * len(rows), mismatches=sum(not row['matches'] for row in rows),
                    strict_mismatches=sum(not row['matches'] for row in rows if row['route'] != 'positional'),
                    positional_mismatches=sum(not row['matches'] for row in rows if row['route'] == 'positional'))
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(f"{len(rows)} cases, {3 * len(rows)} reference/candidate state pairs, {metadata['mismatches']} mismatches")
    raise SystemExit(bool(metadata['mismatches']))


if __name__ == '__main__':
    main()
