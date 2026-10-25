#!/usr/bin/env python3
"""F261-R1/F281: complete linker artifacts after response expansion and handoff."""
import argparse
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile

from reference_lld import reference_lld


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--evidence', type=Path)
    parser.add_argument('--pe-binary', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    lld = reference_lld('ld.lld')
    gnu = os.environ.get("GNU_LD", "ld")
    assert "GNU ld" in subprocess.check_output([gnu, "--version"], text=True)
    rows = []
    env = dict(os.environ, BALD_CACHE='0')
    env.pop('LINK', None)
    env.pop('_LINK_', None)
    with tempfile.TemporaryDirectory(prefix='bald-response-contracts-') as tmp:
        root = Path(tmp)
        def run(command):
            p = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, text=True, timeout=60)
            return dict(command=list(map(str, command)), status=p.returncode, stdout=p.stdout, stderr=p.stderr)
        for name in ('entry', 'extra'):
            source = root / (name + '.s')
            source.write_text(f'.globl {name}\n{name}: ret\n')
            result = run(['clang', '-c', source, '-o', root / (name + '.o')])
            assert result['status'] == 0, result
        a, b = str(root / 'entry.o'), str(root / 'extra.o')
        for dialect, encoding, nested in itertools.product(('gnu', 'posix', 'windows'), ('utf8', 'utf16le', 'utf16be'), (False, True)):
            if dialect == 'gnu' and encoding != 'utf8':
                continue
            for shape, payload in [('joined', a + '\0' + b), ('spaced', a + '\0 ' + b),
                                   ('quoted', '"' + a + '\0suffix" ' + b), ('trailing', a + '\0'),
                                   ('leading', '\0 ' + a), ('empty', '\0'), ('quoted-empty', '"\0" ' + a),
                                   ('control', a + ' ' + b),
                                   ('empty-option-value', '--rpath \"\0suffix\" ' + a),
                                   ('invalid-tail', a + '\0\udcff'),
                                   ('invalid-quoted-tail', '"' + a + '\0\udcff" ' + b),
                                   ('invalid-tail-option', a + '\0\udcff /out:bad')]:
                if shape.startswith('invalid-') and dialect != 'gnu':
                    continue
                rsp = root / 'inner.rsp'
                if encoding == 'utf8':
                    rsp.write_bytes(payload.encode(errors='surrogateescape'))
                else:
                    rsp.write_bytes((b'\xff\xfe' if encoding == 'utf16le' else b'\xfe\xff') + payload.encode('utf-16-le' if encoding == 'utf16le' else 'utf-16-be'))
                if nested:
                    outer = root / 'outer.rsp'
                    outer.write_text('@' + str(rsp))
                    rsp = outer
                switches = [] if dialect == 'gnu' else ['--rsp-quoting=' + dialect]
                def link(tool, flags, output):
                    output.write_bytes(b'prior-output-sentinel')
                    result = run([tool, *flags, *switches, '@' + str(rsp), '-e', 'entry', '-o', output])
                    symbols = []
                    if result['status'] == 0:
                        decoded = run(['nm', output])
                        assert decoded['status'] == 0, decoded
                        symbols = sorted(s.split()[-1] for s in decoded['stdout'].splitlines() if s.split()[-1] in ('entry', 'extra'))
                    return result, symbols
                reference, expected = link(gnu if dialect == 'gnu' else lld, [], root / 'reference')
                for process in ('default', 'no-fork'):
                    flags = ([] if dialect == 'gnu' else ['-flavor', 'gnu']) + ([] if process == 'default' else ['--no-fork'])
                    candidate, symbols = link(binary, flags, root / 'candidate')
                    assert (candidate['status'] == 0) == (reference['status'] == 0), (dialect, encoding, nested, shape, reference, candidate)
                    assert symbols == expected, (dialect, encoding, nested, shape, expected, symbols)
                    rows.append(dict(finding='F261-R1', dialect=dialect, encoding=encoding, nested=nested, shape=shape, process=process, reference=reference, candidate=candidate, symbols=symbols))
        # Both the command line and first response can contain PE-looking rpath values.
        for trigger, in_response, override, process in itertools.product(('/out:', '/OUT:', '-out:'), (False, True), (None, 'posix', 'windows'), ('default', 'no-fork')):
            primary = trigger + 'loader\\lib'
            inner = root / 'flavor.rsp'
            inner.write_text('--rpath ' + primary if in_response else '--rpath secondary\\lib')
            switches = ([] if override is None else ['--rsp-quoting=' + override])
            if not in_response:
                switches += ['--rpath', primary]
            switches += ['@' + str(inner), '-shared', a]
            paths = []
            records = []
            for tool, flags in [(lld, []), (binary, ['-flavor', 'gnu'] + ([] if process == 'default' else ['--no-fork']))]:
                output = root / ('flavor-' + str(len(paths)) + '.so')
                result = run([tool, *flags, *switches, '-o', output])
                assert result['status'] == 0, result
                decoded = run(['readelf', '-d', output])
                paths.append([line.split('[')[-1].split(']')[0] for line in decoded['stdout'].splitlines() if '(RUNPATH)' in line])
                records.append(result)
            assert paths[0] == paths[1], (trigger, in_response, override, records, paths)
            rows.append(dict(finding='F281', trigger=trigger, in_response=in_response, override=override, process=process, commands=records, runpath=paths[0]))
    if args.pe_binary:
        pe_binary = args.pe_binary.resolve()
        with tempfile.TemporaryDirectory(prefix='bald-pe-response-contracts-') as tmp:
            root = Path(tmp)
            for name in ('main', 'extra'):
                source = root / (name + '.s')
                source.write_text(f'.text\n.globl {name}\n{name}: ret\n.section .drectve,"yn"\n.ascii " /EXPORT:{name}"\n')
                result = run(['clang', '-target', 'x86_64-windows-msvc', '-c', source, '-o', root / (name + '.obj')])
                assert result['status'] == 0, result
            a, b = str(root / 'main.obj'), str(root / 'extra.obj')
            shapes = [('joined', a + '\0' + b), ('spaced', a + '\0 ' + b),
                      ('quoted', '"' + a + '\0suffix" ' + b), ('trailing', a + '\0'),
                      ('leading', '\0 ' + a), ('quoted-empty', '"\0" ' + a), ('control', a + ' ' + b)]
            for (shape, payload), encoding, nested, process, explicit in itertools.product(
                    shapes, ('utf8', 'utf16le', 'utf16be'), (False, True), ('default', 'no-fork'), (False, True)):
                rsp = root / 'inner.rsp'
                if encoding == 'utf8':
                    rsp.write_bytes(payload.encode())
                else:
                    rsp.write_bytes((b'\xff\xfe' if encoding == 'utf16le' else b'\xfe\xff') + payload.encode('utf-16-le' if encoding == 'utf16le' else 'utf-16-be'))
                if nested:
                    outer = root / 'outer.rsp'
                    outer.write_text('@' + str(rsp))
                    rsp = outer
                outputs = []
                commands = []
                for tool, flags in [(reference_lld('lld-link'), []),
                                    (pe_binary, (['-flavor', 'link'] if explicit else []) + ([] if process == 'default' else ['--no-fork']))]:
                    output = root / ('image-' + str(len(outputs)) + '.exe')
                    result = run([tool, *flags, '/entry:main', '/subsystem:console', '/nodefaultlib', '/out:' + str(output), '@' + str(rsp)])
                    assert result['status'] == 0, (shape, encoding, nested, process, explicit, result)
                    decoded = run(['llvm-readobj', '--coff-exports', output])
                    assert decoded['status'] == 0, decoded
                    outputs.append(sorted(line.strip().split('Name: ', 1)[1] for line in decoded['stdout'].splitlines() if line.strip().startswith('Name: ')))
                    commands.append(result)
                assert outputs[0] == outputs[1], (shape, encoding, nested, process, explicit, outputs)
                rows.append(dict(finding='F261-R1-PE', shape=shape, encoding=encoding, nested=nested, process=process, explicit=explicit, commands=commands, exports=outputs[0]))
    evidence = dict(rows=rows, count=len(rows))
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(evidence, indent=2) + '\n')
    print(f'{len(rows)} complete candidate/reference link comparisons passed')


if __name__ == '__main__':
    main()
