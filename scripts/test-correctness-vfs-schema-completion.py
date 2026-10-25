#!/usr/bin/env python3
"""F262-R1..R4: schema conversion, actual provider selection and fresh parity."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from reference_lld import reference_lld


def entry_body(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional = struct.unpack_from('<H', data, pe + 20)[0]
    entry = struct.unpack_from('<I', data, pe + 40)[0]
    for index in range(count):
        at = pe + 24 + optional + 40 * index
        _, rva, size, offset = struct.unpack_from('<IIII', data, at + 8)
        if rva <= entry < rva + size:
            return data[offset + entry - rva:offset + entry - rva + 6].hex()
    raise AssertionError('missing file-backed entry')


def main():
    binary = Path(os.path.abspath(sys.argv[1]))
    work = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(tempfile.mkdtemp(prefix='bald-vfs-schema-'))
    work.mkdir(parents=True, exist_ok=True)
    maps, virt = work / 'maps', work / 'virt'
    maps.mkdir(exist_ok=True)
    virt.mkdir(exist_ok=True)
    environment = dict(os.environ, RAYON_NUM_THREADS='1')
    environment.pop('BALD_CACHE', None)
    records = []

    def run(argv, env=environment):
        return subprocess.run(list(map(str, argv)), cwd=work, env=env,
                              capture_output=True, timeout=180)

    def checked(argv):
        result = run(argv)
        assert result.returncode == 0, (argv, result.stderr.decode(errors='replace'))

    for value in [11, 22]:
        source = work / f'{value}.s'
        source.write_text(f'.text\n.globl mainCRTStartup\nmainCRTStartup: mov ${value}, %eax\nret\n')
        checked(['clang', '--target=x86_64-pc-windows-msvc', '-c', source, '-o', work / f'{value}.obj'])
    for path, value in [(virt / 'entry.obj', 22), (maps / 'real.obj', 11), (work / 'real.obj', 22)]:
        shutil.copyfile(work / f'{value}.obj', path)

    def node(name=None, external=None, **fields):
        return dict(type='file', name=str(name or virt / 'entry.obj'),
                    **{'external-contents': str(external or work / '11.obj')}) | fields

    def case(label, text, expected=11, query=None):
        overlay = maps / 'map.yaml'
        overlay.write_text(text)
        query = query or virt / 'entry.obj'
        for arm, linker in [('reference', reference_lld('lld-link')), ('candidate', binary)]:
            output = work / f'{arm}.exe'
            args = [linker, '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
                    '/out:' + str(output), '/vfsoverlay:' + str(overlay), query]
            for _ in range(2):
                result = run(args)
                assert (result.returncode == 0) == (expected is not None), (label, arm, result.stderr)
                if expected is not None:
                    assert entry_body(output) == f'b8{expected:02x}000000c3', (label, arm, entry_body(output))
                else:
                    assert b'Invalid vfs overlay' in result.stderr, (label, arm, result.stderr)
            if arm == 'candidate' and expected is not None:
                retained = output.read_bytes()
                fresh = run(args, dict(environment, BALD_CACHE='0'))
                assert fresh.returncode == 0 and output.read_bytes() == retained, (label, fresh.stderr)
        records.append(dict(label=label, selected_body=expected))

    for yes, no in [('yes', 'no'), ('on', 'off'), ('1', '0'), ('"TRUE"', '"FALSE"')]:
        for spelling, enabled in [(yes, True), (no, False)]:
            roots = json.dumps([node(virt / 'ENTRY.OBJ')])
            case(f'case-sensitive-{spelling}', f'version: 0\ncase-sensitive: {spelling}\nroots: {roots}', 22 if enabled else 11)
            roots = json.dumps([node()])
            case(f'external-names-{spelling}', f'version: 0\nuse-external-names: {spelling}\nroots: {roots}', 11 if enabled else 22)
            roots = json.dumps([node(**{'use-external-name': enabled})])
            case(f'per-entry-external-name-{spelling}',
                 f'version: 0\nuse-external-names: false\nroots: {roots}'.replace(
                     f'"use-external-name": {str(enabled).lower()}', f'"use-external-name": {spelling}'),
                 11 if enabled else 22)
            roots = json.dumps([node(external='real.obj')])
            case(f'overlay-relative-{spelling}', f'version: 0\noverlay-relative: {spelling}\nroots: {roots}', 11 if enabled else 22)
            # COFF opens the original name after a VFS status miss in either mode.
            for mapped in [True, False]:
                roots = json.dumps([node(external=work / ('11.obj' if mapped else 'missing.obj'))])
                case(f'fallthrough-{spelling}-{mapped}', f'version: 0\nfallthrough: {spelling}\nroots: {roots}', 11 if mapped else 22)

    for policy, expected in [('fallthrough', 11), ('fallback', 22), ('redirect-only', 11)]:
        case('redirect-' + policy, json.dumps({'version': 0, 'redirecting-with': policy, 'roots': [node()]}), expected)
    for scalar in ['123', '1.5', 'true', 'null', '001', '0x10', 'normal']:
        shutil.copyfile(work / '11.obj', maps / scalar)
        checked(['llvm-ar', 'rcs', maps / (scalar + '.lib'), work / '11.obj'])
        for quoted in [False, True]:
            token = json.dumps(scalar) if quoted else scalar
            roots = '[{type: directory, name: ' + json.dumps(str(virt)) + ', contents: [{type: file, name: ' + token + ', external-contents: ' + token + '}]}]'
            case(f'scalar-object-{scalar}-{quoted}', 'version: 0\noverlay-relative: true\nroots: ' + roots, query=virt / scalar)
            roots = roots.replace('external-contents: ' + token, 'external-contents: ' + json.dumps(scalar + '.lib'))
            case(f'scalar-library-{scalar}-{quoted}', 'version: 0\noverlay-relative: true\nroots: ' + roots, query=virt / scalar)
    for token in ['0', '00', '-0', '"0000"', '"-0"', '"00"']:
        case('version-' + token, f'version: {token}\nroots: ' + json.dumps([node()]))
    for token in ['+0', '"+0"', '0x0', '0o0', '0b0', '1', '-1', '999999999999999999999999999999', '[]', '{}', 'null']:
        case('bad-version-' + token, f'version: {token}\nroots: []', None)
    for field in ['case-sensitive', 'use-external-names', 'overlay-relative', 'fallthrough']:
        for token in ['2', 'garbage', '[]', 'null']:
            case(f'bad-{field}-{token}', f'version: 0\n{field}: {token}\nroots: []', None)
    for value in ['true', 'false', 'garbage']:
        for fields in [f'fallthrough: {value}\nredirecting-with: fallthrough', f'redirecting-with: fallback\nfallthrough: {value}']:
            case('conflict-' + fields.replace('\n', '-'), f'version: 0\n{fields}\nroots: []', None)
    for field in ['name', 'external-contents']:
        for value in [[], {}]:
            case('nonscalar-' + field + str(value), json.dumps({'version': 0, 'roots': [node(**{field: value})]}) if field != 'name' else json.dumps({'version': 0, 'roots': [node(name='unused') | {'name': value}]}), None)

    # Edit scalar-backed object and archive providers at the same path.
    for kind, scalar in [('object', '123'), ('archive', '456')]:
        for value in [11, 22, 11]:
            provider = maps / scalar
            if kind == 'object':
                shutil.copyfile(work / f'{value}.obj', provider)
            else:
                provider.unlink(missing_ok=True)
                checked(['llvm-ar', 'rcs', provider, work / f'{value}.obj'])
            roots = '[{type: file, name: ' + json.dumps(str(virt / 'numeric')) + ', external-contents: ' + scalar + '}]'
            case(f'edited-{kind}-{value}', 'version: 0\noverlay-relative: true\nroots: ' + roots, value, virt / 'numeric')
    source = Path(__file__).resolve().parents[1] / 'crates' / 'bald-vfs-overlay' / 'src'
    evidence = dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    source_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(source.glob('*.rs'))},
                    reference=str(reference_lld('lld-link')), cases=records)
    (work / 'results.json').write_text(json.dumps(evidence, indent=2) + '\n')
    print(f'{len(records)} F262 schema/provider cases passed; results: {work / "results.json"}')


if __name__ == '__main__':
    main()
