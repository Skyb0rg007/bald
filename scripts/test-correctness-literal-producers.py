#!/usr/bin/env python3
"""Compare exact section payloads for GNU literal input registrations."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

spec = importlib.util.spec_from_file_location('inputs', Path(__file__).with_name('test-correctness-positional-inputs.py'))
inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inputs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--source', default='unspecified')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--allow-mismatches', action='store_true')
    parser.add_argument('--baseline-report', type=Path)
    args = parser.parse_args()
    binary = args.bald.resolve()
    rows = []
    diagnostics = []
    with tempfile.TemporaryDirectory(prefix='bald-literal-producers-') as tmp:
        root = Path(tmp)
        (root/'ld').symlink_to(binary)
        (root/'entry.s').write_bytes(inputs.ENTRY)
        assert inputs.run(['clang', '-c', 'entry.s', '-o', 'entry.o'], root)['status'] == 0
        shared = root/'shared-local'
        (shared/'sub').mkdir(parents=True)
        (shared/'ld').symlink_to(binary)
        (shared/'entry.o').write_bytes((root/'entry.o').read_bytes())
        for generation, name, value in [(0, b'a.o', 0x11), (1, b'a-\xff.o', 0x22),
                                         (2, b'a-\xc3.o', 0x33), (3, b'a.o', 0x44)]:
            (root/'tag.s').write_text(f'.section .tag,"a"\n.byte {value}\n')
            assert inputs.run(['clang', '-c', 'tag.s', '-o', name], root)['status'] == 0
            (root/'tag.s').write_text('.section .tag,"a"\n.byte 0x55\n')
            assert inputs.run(['clang', '-c', 'tag.s', '-o', 'b.o'], root)['status'] == 0
            # This valid registration has no cwd a.o for the literal to open.
            # Universal backend detection must allow the earlier positional
            # script's subdirectory INPUT to supply it before opening markers.
            (shared/'sub'/'a.o').write_bytes((root/os.fsdecode(name)).read_bytes())
            (shared/'sub'/'inputs.ld').write_bytes(b'INPUT(a.o)\n')
            layout, _ = inputs.script(b'"a.o"(.tag)', None, False)
            (shared/'layout.ld').write_bytes(layout)
            observe(dict(generation=generation, case='shared-missing-producer', script_hex=layout.hex()),
                    shared, ['sub/inputs.ld', '-T', 'layout.ld'], rows, 'shared-missing-producer')
            if generation == 1:
                assert inputs.run(['clang', '-c', 'tag.s', '-o', 'a-�.o'], root)['status'] == 0
            for archive in ['objects', 'regular', 'thin']:
                if archive != 'objects':
                    (root/'lib.a').unlink(missing_ok=True)
                    assert inputs.run(['ar', 'crT' if archive == 'thin' else 'cr', 'lib.a', name, 'b.o'], root)['status'] == 0
                names = [name, b'b.o'] if archive == 'objects' else [b'lib.a']
                literal = name if archive == 'objects' else b'lib.a'
                for input_command in ['INPUT', 'GROUP']:
                    for selector_name in [literal, b'./'+literal]:
                        for exclusion in [None, literal, b'./'+literal]:
                            selected = b'"'+selector_name+b'"('
                            if exclusion is not None:
                                selected += b'EXCLUDE_FILE("'+exclusion+b'") '
                            selected += b'.tag)'
                            body, _ = inputs.script(selected, names, False)
                            body = body.replace(b'INPUT(', input_command.encode()+b'(', 1)
                            for route in ['direct', 'include', 'positional', 'positional-include']:
                                (root/'body.ld').write_bytes(body)
                                (root/'layout.ld').write_bytes(b'INCLUDE body.ld\n' if 'include' in route else body)
                                flags = [b'layout.ld'] if route.startswith('positional') else [b'-T', b'layout.ld']
                                if archive != 'objects':
                                    flags = [b'--whole-archive', *flags, b'--no-whole-archive']
                                for argv_order in ['none', 'before', 'after']:
                                    argv = [] if argv_order == 'none' else [literal]
                                    flags_ordered = [*argv, *flags] if argv_order == 'before' else [*flags, *argv]
                                    if archive != 'objects' and argv:
                                        flags_ordered = [b'--whole-archive', *flags_ordered, b'--no-whole-archive']
                                    row = dict(generation=generation, archive=archive, input_command=input_command,
                                               route=route, argv_order=argv_order, selector_hex=selected.hex(),
                                               script_hex=body.hex())
                                    exclusion_kind = 'none' if exclusion is None else ('dot' if exclusion.startswith(b'./') else 'raw')
                                    selector_kind = 'dot' if selector_name.startswith(b'./') else 'raw'
                                    observe(row, root, flags_ordered, rows, 'ordinary-'+archive+'-'+input_command+'-'+route+'-'+argv_order+'-'+selector_kind+'-'+exclusion_kind)
            # Change only raw registration spelling while retaining the same
            # underlying object. A script edit must invalidate stale bindings.
            for route in ['direct', 'include', 'positional', 'positional-include']:
                selected = b'"./a.o"(.tag)'
                body, _ = inputs.script(selected, [b'a.o' if generation % 2 == 0 else b'./a.o', b'b.o'], False)
                (root/'body.ld').write_bytes(body)
                (root/'layout.ld').write_bytes(b'INCLUDE body.ld\n' if 'include' in route else body)
                flags = ['layout.ld'] if route.startswith('positional') else ['-T', 'layout.ld']
                observe(dict(generation=generation, case='same-inode-edit', route=route, script_hex=body.hex()),
                        root, flags, rows, 'same-inode-edit-'+route)
            # Repeated literals and cross-script INPUT/literal registrations.
            for scenario, (first, second) in enumerate([
                (b'SECTIONS { .chosen : { "'+name+b'"(.tag) "'+name+b'"(.other) } }', b''),
                (b'SECTIONS { .chosen : { "'+name+b'"(.tag) } }', b'SECTIONS { .other : { "'+name+b'"(.tag) } }'),
                (b'INPUT("'+name+b'")', b'SECTIONS { .chosen : { "'+name+b'"(.tag) } .other : { *(.tag) } }'),
                (b'SECTIONS { .chosen : { "'+name+b'"(.tag) } .other : { *(.tag) } }', b'INPUT("'+name+b'")'),
            ]):
                # The same scripts also run through -T, which replaces the
                # default address policy and needs an executable text base.
                prefix = b'SECTIONS { . = 0x400000; .text : { *(.text) } '
                first = first.replace(b'SECTIONS {', prefix)
                second = second.replace(b'SECTIONS {', prefix)
                (root/'one.ld').write_bytes(first)
                (root/'two.ld').write_bytes(second)
                row = dict(generation=generation, case='multi-script', scenario=scenario, first_hex=first.hex(), second_hex=second.hex())
                for flags in [['one.ld', 'two.ld'], ['-T', 'one.ld', 'two.ld'],
                              ['two.ld', '-T', 'one.ld'], ['-T', 'one.ld', '-T', 'two.ld']]:
                    current = dict(row, arguments=flags)
                    observe(current, root, flags, rows, 'multi-'+str(flags)+'-'+str(scenario))
        diagnostics = collisions(root)
        search_order(root, rows, diagnostics)
    report = dict(source=args.source, runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), binary=str(binary), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  reference=inputs.run(['/usr/bin/ld', '--version'], Path('/')), rows=rows, diagnostics=diagnostics,
                  pairs=len(rows), mismatches=sum(row['mismatch'] for row in rows), invalid_reference_rows=sum(not row['valid'] for row in rows),
                  missing_cache_rows=sum(not row['retained']['cache_bytes'] for row in rows),
                  diagnostic_mismatches=sum(row['mismatch'] for row in diagnostics))
    if args.baseline_report:
        before = json.loads(gzip.decompress(args.baseline_report.read_bytes()))
        def identity(row):
            return tuple(str(row.get(key)) for key in ['generation', 'archive', 'input_command', 'route', 'argv_order', 'selector_hex', 'case', 'scenario', 'arguments'])
        previous = {identity(row): row for row in before['rows']}
        assert len(previous) == len(rows)
        for row in rows:
            prior = previous[identity(row)]
            assert facts(row['reference']) == facts(prior['reference'])
            row['baseline_mismatch'] = prior['mismatch']
            row['new_mismatch'] = row['mismatch'] and not prior['mismatch']
            row['changed_unresolved'] = row['mismatch'] and facts(row['fresh']) != facts(prior['fresh'])
        report['new_mismatches'] = sum(row['new_mismatch'] for row in rows)
        report['changed_unresolved_rows'] = sum(row['changed_unresolved'] for row in rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, indent=2).encode()+b'\n'
    args.output.write_bytes(gzip.compress(data, mtime=0) if args.output.suffix == '.gz' else data)
    print(json.dumps({key: value for key, value in report.items() if key not in ['rows', 'reference', 'diagnostics']}))
    if not args.allow_mismatches:
        assert report['mismatches'] == 0
        assert report['invalid_reference_rows'] == 0
        assert report['missing_cache_rows'] == 0
        assert report['diagnostic_mismatches'] == 0


def observe(row, root, flags, rows, cache_key):
    observations = []
    retained_id = hashlib.sha256(cache_key.encode()).hexdigest()[:16]
    for arm, linker, cache in [('reference', '/usr/bin/ld', 'off'), ('fresh', root/'ld', 'off'),
                               ('retained', root/'ld', str(root/('cache-'+retained_id)))]:
        out = root/(arm+'-'+retained_id if arm == 'retained' else arm)
        options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
        if arm == 'retained':
            options += ['--incremental', '--stats']
        result = inputs.run([linker, *options, *flags, 'entry.o', '-e', '_start', '-o', out], root, cache)
        if result['status'] == 0:
            result['sections'] = inputs.payload(out)
            result['execution'] = subprocess.run([out], timeout=10).returncode
        result['reuse'] = reuse(result)
        if arm == 'retained':
            result['cache_bytes'] = Path(cache).stat().st_size if Path(cache).exists() else 0
            warm = inputs.run([linker, *options, *flags, 'entry.o', '-e', '_start', '-o', out], root, cache)
            if warm['status'] == 0:
                warm['sections'] = inputs.payload(out)
                warm['execution'] = subprocess.run([out], timeout=10).returncode
            warm['reuse'] = reuse(warm)
            result['warm'] = warm
            observations.append(facts(warm))
        row[arm] = result
        observations.append(facts(result))
    row['mismatch'] = any(value != observations[0] for value in observations[1:])
    row['valid'] = observations[0][0] and observations[0][2] == 7
    rows.append(row)


def facts(result):
    return (result['status'] == 0, result.get('sections'), result.get('execution'))


def reuse(result):
    text = bytes.fromhex(result['stderr_hex']).decode(errors='replace')
    return [dict(phase=phase, reused=int(hits), rebuilt=int(misses))
            for phase, hits, misses in re.findall(r'incremental ([^:]+): reused (\d+) groups, rebuilt (\d+) groups', text)]


def collisions(root):
    rows = []
    original = (root/'a.o').read_bytes()
    original_sha = hashlib.sha256(original).hexdigest()
    for output, named, hardlink in [(b'target.o', b'target.o', False),
                                   (b'target.o', b'./target.o', False),
                                   (b'target.o', b'alias.o', True),
                                   (b'target-\xff.o', b'target-\xff.o', False),
                                   (b'target-\xff.o', b'./target-\xff.o', False)]:
        for route in ['direct', 'positional', 'argv']:
            layout = b'SECTIONS { .chosen : { "'+named+b'"(.tag) } }'
            (root/'collision.ld').write_bytes(layout)
            flags = ['-T', 'collision.ld'] if route == 'direct' else ['collision.ld']
            if route == 'argv':
                flags = [named]
            row = dict(case='output-collision', route=route, output_hex=output.hex(), named_hex=named.hex(), hardlink=hardlink, expected_success=hardlink)
            for arm, linker in [('reference', '/usr/bin/ld'), ('fresh', root/'ld')]:
                target = root/os.fsdecode(output)
                alias = root/os.fsdecode(named)
                if hardlink:
                    alias.unlink(missing_ok=True)
                target.unlink(missing_ok=True)
                target.write_bytes(original)
                if hardlink:
                    os.link(target, alias)
                options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
                result = inputs.run([linker, *options, *flags, '-o', output], root)
                result['input_before_sha256'] = original_sha
                source = alias if hardlink else target
                result['input_after_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest() if source.exists() else None
                result['input_preserved'] = result['input_after_sha256'] == original_sha
                if result['status'] == 0:
                    result['sections'] = inputs.payload(target)
                row[arm] = result
            row['mismatch'] = ((row['reference']['status'] == 0) != hardlink
                               or (row['fresh']['status'] == 0) != hardlink
                               or row['reference'].get('sections') != row['fresh'].get('sections')
                               or not row['fresh']['input_preserved'])
            rows.append(row)
    return rows


def search_order(root, rows, diagnostics):
    work = root/'search-dir-order'
    (work/'sub').mkdir(parents=True)
    (work/'ld').symlink_to(root/'ld')
    (work/'entry.o').write_bytes((root/'entry.o').read_bytes())
    source = work/'sub'/'a.o'
    source.write_bytes((root/'a.o').read_bytes())
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    body, _ = inputs.script(b'"a.o"(.tag)', None, False)
    (work/'one.ld').write_bytes(body)
    (work/'two.ld').write_bytes(b'SEARCH_DIR(sub)\n')
    for flags in [['one.ld', 'two.ld'], ['two.ld', '-T', 'one.ld'],
                  ['-T', 'one.ld', '-T', 'two.ld']]:
        observe(dict(case='search-dir-order', arguments=flags, script_hex=body.hex()),
                work, flags, rows, 'search-dir-order-'+str(flags))
    flags = ['-T', 'one.ld', 'two.ld']
    row = dict(case='search-dir-order', arguments=flags, expected='missing-before-later-positional-search')
    for arm, linker in [('reference', '/usr/bin/ld'), ('fresh', work/'ld')]:
        options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
        result = inputs.run([linker, *options, *flags, 'entry.o', '-e', '_start', '-o', 'missing-'+arm], work)
        result['input_before_sha256'] = before
        result['input_after_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
        result['input_preserved'] = result['input_after_sha256'] == before
        row[arm] = result
    row['mismatch'] = row['reference']['status'] == 0 or row['fresh']['status'] == 0 or not row['fresh']['input_preserved']
    diagnostics.append(row)


if __name__ == '__main__':
    main()
