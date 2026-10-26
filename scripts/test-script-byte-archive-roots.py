#!/usr/bin/env python3
"""Check native ENTRY identity and EXTERN archive/GC roots with retained edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from reference_lld import reference_lld


COMMANDS = []

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(args):
    env = os.environ.copy()
    env.pop('BALD_CACHE', None)
    result = subprocess.run(list(map(str, args)), env=env, capture_output=True, timeout=60)
    COMMANDS.append({'command': list(map(str, args)), 'returncode': result.returncode,
                     'stdout': result.stdout.decode(errors='replace'), 'stderr': result.stderr.decode(errors='replace')})
    assert result.returncode == 0, (args, result.stderr)
    return result


def symbols(path):
    data = path.read_bytes()
    at = struct.unpack_from('<Q', data, 40)[0]
    size, count = struct.unpack_from('<HH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, at + i * size) for i in range(count)]
    result = {}
    for h in headers:
        if h[1] != 2:
            continue
        names = headers[h[6]]
        strings = data[names[4]:names[4] + names[5]]
        for pos in range(h[4], h[4] + h[5], h[9]):
            n, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, pos)
            name = strings[n:].split(b'\0', 1)[0]
            if index:
                result[name] = value
    return result


def function(name, status):
    return (b'.text\n.global "' + name + b'"\n"' + name + b'":\nmov $60,%eax\nmov $' +
            str(status).encode() + b',%edi\nsyscall\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source-commit')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    references = {'gnu': Path('/usr/bin/ld'), 'lld': Path(reference_lld('ld.lld'))}
    candidates = {}
    for flavor, name in [('gnu', 'ld'), ('lld', 'ld.lld')]:
        candidates[flavor] = out / name
        candidates[flavor].unlink(missing_ok=True)
        candidates[flavor].symlink_to(args.bald.resolve())
    rows = []
    for suffix in [b'\xff', b'\xc3', b'ascii', 'é'.encode(), '�'.encode()]:
        raw = b'provider_' + suffix
        decoy = b'decoy_' + '�'.encode()
        for route in ['entry', 'regular', 'thin']:
            case = out / f'{suffix.hex()}-{route}'
            case.mkdir(exist_ok=True)
            entry = case / 'main.o'
            source = case / 'main.s'
            source.write_bytes(function(b'_start', 11 if route == 'entry' else 7) +
                               (function(raw, 7) + function(decoy, 19) if route == 'entry' else b''))
            run(['as', '-o', entry, source])
            inputs = [entry]
            if route != 'entry':
                members = []
                for tag, name in [('raw', raw), ('decoy', decoy)]:
                    assembly, obj = case / f'{tag}.s', case / f'{tag}.o'
                    assembly.write_bytes(function(name, 13))
                    run(['as', '-o', obj, assembly])
                    members.append(obj)
                archive = case / 'libproviders.a'
                archive.unlink(missing_ok=True)
                run(['ar', 'crsT' if route == 'thin' else 'crs', archive, *members])
                inputs.append(archive)
            script = case / 'layout.ld'
            def text(name):
                return ((b'ENTRY("' if route == 'entry' else b'ENTRY(_start) EXTERN("') + name +
                        b'") SECTIONS { . = 0x400000; .text : { *(.text) } }\n')
            for gc in [False, True]:
                for flavor, reference in references.items():
                    states = []
                    for state, selected in [('initial', raw), ('edit', b'_start' if route == 'entry' else decoy),
                                            ('restored', raw)]:
                        script.write_bytes(text(selected))
                        values = {}
                        for label, linker in [('reference', reference), ('candidate', candidates[flavor])]:
                            image = case / f'{flavor}-{int(gc)}-{label}'
                            command = [linker, '-T', script, *inputs, '-o', image]
                            if gc:
                                command.append('--gc-sections')
                            run(command)
                            syms = symbols(image)
                            if route == 'entry':
                                assert struct.unpack_from('<Q', image.read_bytes(), 24)[0] == syms[selected]
                                expected = 11 if selected == b'_start' else 7
                            else:
                                assert selected in syms
                                assert (decoy if selected == raw else raw) not in syms
                                expected = 7
                            execution = subprocess.run([str(image)], timeout=5)
                            COMMANDS.append({'command': [str(image)], 'returncode': execution.returncode})
                            assert execution.returncode == expected, (image, state, execution.returncode)
                            values[label] = {name.hex(): value for name, value in syms.items()
                                             if name in [raw, decoy, b'_start']}
                            states.append({'state': state, 'arm': label, 'image_sha256': digest(image),
                                           'symbols': values[label], 'native_exit': execution.returncode,
                                           'script_hex': script.read_bytes().hex()})
                            if label == 'candidate':
                                fresh = case / f'{flavor}-{int(gc)}-fresh'
                                fresh.unlink(missing_ok=True)
                                cache = Path(str(fresh) + '.bald-cache')
                                if cache.is_dir():
                                    import shutil
                                    shutil.rmtree(cache)
                                elif cache.exists():
                                    cache.unlink()
                                fresh_command = [linker, '-T', script, *inputs, '-o', fresh]
                                if gc:
                                    fresh_command.append('--gc-sections')
                                run(fresh_command)
                                assert fresh.read_bytes() == image.read_bytes()
                        # Linkers may place input sections at different offsets; symbol inclusion
                        # and the selected entry/runtime are independently checked above.
                        assert values['reference'].keys() == values['candidate'].keys()
                    rows.append({'suffix': suffix.hex(), 'route': route, 'gc': gc, 'flavor': flavor,
                                 'retained_edit_restore': True, 'states': states})
    metadata = {'source_commit': args.source_commit, 'checkout_commit': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'candidate_sha256': digest(args.bald.resolve()), 'reproducer_sha256': digest(Path(__file__)),
                'references': {flavor: {'path': str(path), 'sha256': digest(path),
                                       'version': run([path, '--version']).stdout.decode().splitlines()[0]}
                               for flavor, path in references.items()},
                'cases': rows, 'commands': COMMANDS}
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(f'{len(rows)} reference/candidate cases, each initial/edit/restored and fresh-byte checked')


if __name__ == '__main__':
    main()
