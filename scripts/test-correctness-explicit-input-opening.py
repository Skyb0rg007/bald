#!/usr/bin/env python3
"""Strict reference checks for F330 INPUT lookup and containing-script identity."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from reference_lld import reference_lld
import runpy

SUPPORT = runpy.run_path(str(Path(__file__).with_name("test-correctness-positional-inputs.py")))
run, payload, ENTRY = (SUPPORT[key] for key in ["run", "payload", "ENTRY"])



def facts(result):
    return result['status'] == 0, result.get('sections'), result.get('execution')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', required=True, type=Path)
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    bald = args.bald.resolve()
    lld = reference_lld('ld.lld')
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-explicit-opening-') as temporary:
        root = Path(temporary)
        for name in ['ld', 'ld.lld']:
            (root/name).symlink_to(bald)
        (root/'entry.s').write_bytes(ENTRY)
        assert run(['clang', '-c', 'entry.s', '-o', 'entry.o'], root)['status'] == 0
        scenarios = ['direct-absolute', 'direct-dot', 'direct-sub', 'direct-sub-dot', 'include-cwd',
                     'include-sub', 'include-sub-dot', 'include-alias', 'include-lib', 'include-nested', 'input-lib',
                     'include-missing', 'input-only-sub', 'input-only-include']
        for identity in ['ascii', 'native']:
            a = b'a.o' if identity == 'ascii' else b'a-\xff.o'
            child = b'body.ld' if identity == 'ascii' else b'body-\xc3.ld'
            for scenario in scenarios:
                for route in ['direct', 'positional']:
                    work = root/(identity+'-'+scenario+'-'+route)
                    work.mkdir()
                    for directory in ['sub', 'lib', 'inner']:
                        (work/directory).mkdir()
                    for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', lld)]:
                        for generation in range(3):
                            for directory, value in [('', 0x11+generation), ('sub', 0x22+generation), ('lib', 0x33+generation)]:
                                (work/'tag.s').write_text(f'.section .tag,"a"\n.byte {value}\n')
                                target = work/directory/os.fsdecode(a)
                                assert run(['clang', '-c', 'tag.s', '-o', target], work)['status'] == 0
                            if scenario == 'input-lib' and generation != 1:
                                (work/os.fsdecode(a)).unlink()
                            # The exact exclusion distinguishes cwd, dot, subdirectory,
                            # and -L opening names; generation two also edits spelling.
                            exclusion = a if generation != 1 else b'sub/'+a
                            body = b'INPUT("'+a+b'") SECTIONS { . = 0x400000; .text : { *(.text) } '
                            body += b'.chosen 0x500000 : { *(EXCLUDE_FILE("'+exclusion+b'") .tag) } '
                            body += b'.other 0x501000 : { *(.tag) } }\n'
                            top = work/'sub/layout.ld' if scenario in ['direct-sub', 'direct-sub-dot', 'include-cwd', 'include-missing', 'input-only-sub', 'input-only-include'] else work/'layout.ld'
                            if scenario.startswith('include-'):
                                included = b'sub/'+child if scenario.startswith('include-sub') else child
                                if scenario == 'include-sub-dot':
                                    included = b'sub/./'+child
                                location = work/'sub' if scenario in ['include-lib', 'include-missing'] else work
                                if scenario.startswith('include-sub'):
                                    location = work/'sub'
                                (location/os.fsdecode(child)).write_bytes(body)
                                if scenario == 'include-lib':
                                    cwd_child = work/os.fsdecode(child)
                                    cwd_child.unlink(missing_ok=True)
                                    if generation == 1:
                                        cwd_child.write_bytes(body)
                                # A distinct parent-local decoy proves INCLUDE searches
                                # cwd/-L independently from the outer script directory.
                                if scenario == 'include-cwd':
                                    (work/'sub'/os.fsdecode(child)).write_bytes(body.replace(a, b'absent.o'))
                                if scenario == 'include-nested':
                                    (work/'inner'/os.fsdecode(child)).write_bytes(body)
                                    (work/'sub/outer.ld').write_bytes(b'INCLUDE \"inner/'+child+b'\"')
                                    included = b'sub/outer.ld'
                                top.write_bytes(b'INCLUDE "'+included+b'"\n')
                                if scenario == 'include-alias':
                                    offset = body.index(b'SECTIONS')
                                    (work/'sub'/os.fsdecode(child)).write_bytes(body[:offset])
                                    top.write_bytes(b'INCLUDE "sub/'+child+b'" INCLUDE "sub/./'+child+b'" '+body[offset:])
                            else:
                                top.write_bytes(body)
                            if scenario.startswith('input-only-'):
                                offset = body.index(b'SECTIONS')
                                (work/'sections.ld').write_bytes(body[offset:])
                                top.write_bytes(body[:offset])
                                if scenario == 'input-only-include':
                                    (work/os.fsdecode(child)).write_bytes(body[:offset])
                                    top.write_bytes(b'INCLUDE "'+child+b'"')
                            script_arg = os.fsencode(top.relative_to(work))
                            if scenario == 'direct-absolute':
                                script_arg = os.fsencode(top)
                            if scenario == 'direct-dot':
                                script_arg = b'./'+script_arg
                            if scenario == 'direct-sub-dot':
                                script_arg = b'sub/./layout.ld'
                            flags = [script_arg] if route == 'positional' else [b'-T', script_arg]
                            if scenario.startswith('input-only-'):
                                flags += [b'-T', b'sections.ld']
                            if scenario == 'include-lib':
                                flags = [b'-Lsub', *flags]
                            if scenario == 'input-lib':
                                flags = [b'-Llib', *flags]
                            row = dict(identity=identity, scenario=scenario, route=route,
                                       dialect=dialect, generation=generation,
                                       script_hex=top.read_bytes().hex(), body_hex=body.hex())
                            observations = []
                            for arm, linker, cache in [
                                ('reference', reference, 'off'),
                                ('fresh', root/('ld' if dialect == 'gnu' else 'ld.lld'), 'off'),
                                ('retained', root/('ld' if dialect == 'gnu' else 'ld.lld'), str(work/('cache-'+dialect))),
                            ]:
                                out = work/(dialect+'-'+arm)
                                options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
                                if arm == 'retained':
                                    options += ['--incremental', '--stats']
                                argv = [linker, *options, *flags, root/'entry.o', '-e', '_start', '-o', out]
                                result = run(argv, work, cache)
                                if result['status'] == 0:
                                    result['sections'] = payload(out)
                                    result['execution'] = subprocess.run([out], timeout=10).returncode
                                row[arm] = result
                                observations.append(facts(result))
                                if arm == 'retained':
                                    result['cache_bytes'] = Path(cache).stat().st_size if Path(cache).exists() else 0
                                    warm = run(argv, work, cache)
                                    if warm['status'] == 0:
                                        warm['sections'] = payload(out)
                                        warm['execution'] = subprocess.run([out], timeout=10).returncode
                                    result['warm'] = warm
                                    observations.append(facts(warm))
                            valid = scenario != 'include-missing'
                            row['valid'] = (row['reference']['status'] == 0) == valid
                            if valid:
                                row['valid'] &= row['reference'].get('execution') == 7
                            row['mismatch'] = any(observation != observations[0] for observation in observations[1:])
                            rows.append(row)
    report = dict(source=args.source, binary=str(bald), binary_sha256=hashlib.sha256(bald.read_bytes()).hexdigest(),
                  runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  references={str(p): dict(sha256=hashlib.sha256(Path(p).read_bytes()).hexdigest(),
                              version=subprocess.run([p, '--version'], capture_output=True, text=True).stdout.strip())
                              for p in ['/usr/bin/ld', lld]},
                  rows=rows, pairs=len(rows), mismatches=sum(row['mismatch'] for row in rows),
                  invalid_rows=sum(not row['valid'] for row in rows),
                  missing_cache_rows=sum(row['scenario'] != 'include-missing' and not row['retained']['cache_bytes'] for row in rows))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, indent=2).encode()+b'\n'
    args.output.write_bytes(gzip.compress(data, mtime=0) if args.output.suffix == '.gz' else data)
    print(json.dumps({key: value for key, value in report.items() if key != 'rows'}))
    assert report['mismatches'] == report['invalid_rows'] == report['missing_cache_rows'] == 0, args.output


if __name__ == '__main__':
    main()
