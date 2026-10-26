#!/usr/bin/env python3
"""Compare exact INPUT filename selection across explicit and positional scripts."""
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

ENTRY = b'.globl _start\n.text\n_start: mov $60,%eax; mov $7,%edi; syscall\n'


def run(argv, cwd, cache='off'):
    argv = [os.fsencode(a) for a in argv]
    proc = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=60,
                          env=dict(os.environ, BALD_CACHE=cache))
    return dict(argv_hex=[a.hex() for a in argv], status=proc.returncode,
                stdout_hex=proc.stdout.hex(), stderr_hex=proc.stderr.hex())


def payload(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    at = struct.unpack_from('<Q', data, 40)[0]
    stride, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, at+i*stride) for i in range(count)]
    table = headers[strings]
    names = data[table[4]:table[4]+table[5]]
    return {names[h[0]:].split(b'\0')[0].decode(): data[h[4]:h[4]+h[5]].hex()
            for h in headers if names[h[0]:].split(b'\0')[0] in [b'.chosen', b'.other']}


def script(selector, inputs, include):
    body = b'SECTIONS { . = 0x400000; .text : { *(.text) } .chosen 0x500000 : { '
    body += selector+b' } .other 0x501000 : { *(.tag) } }\n'
    if inputs is not None:
        body = b'INPUT('+b' '.join(b'"'+name+b'"' for name in inputs)+b')\n'+body
    return body, b'INCLUDE body.ld\n' if include else body


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bald', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    ap.add_argument('--source', default='unspecified', help='Source revision of the supplied binary')
    ap.add_argument('--allow-mismatches', action='store_true', help='Record failing baseline pairs')
    ap.add_argument('--baseline-report', type=Path, help='Same runner matrix against the untouched baseline; classify residual differences')
    ap.add_argument('--quick', action='store_true', help='Only the original 48-pair discovery matrix')
    args = ap.parse_args()
    bald = args.bald.resolve()
    lld = reference_lld('ld.lld')
    rows = []
    with tempfile.TemporaryDirectory(prefix='bald-positional-input-') as temporary:
        root = Path(temporary)
        for name in ['ld', 'ld.lld']:
            (root/name).symlink_to(bald)
        (root/'entry.s').write_bytes(ENTRY)
        assert run(['clang', '-c', 'entry.s', '-o', 'entry.o'], root)['status'] == 0
        for tag, value in [('a', 0x11), ('b', 0x22), ('decoy', 0x33)]:
            (root/'tag.s').write_text(f'.section .tag,"a"\n.byte {value}\n')
            assert run(['clang', '-c', 'tag.s', '-o', tag+'.o'], root)['status'] == 0
        configurations = ['bare'] if args.quick else [
            'bare', 'dot-script', 'absolute-script', 'sub-fallback', 'sub-local',
            'dot-input', 'parent-input', 'libdir', 'argv', 'archive', 'thin', 'decoy']
        for identity in ['ascii', 'native']:
            a = b'a.o' if identity == 'ascii' else b'a-\xff.o'
            b = b'b.o'
            for configuration in configurations:
                work = root/(identity+'-'+configuration)
                work.mkdir()
                sub = work/'sub'
                sub.mkdir()
                object_dir = sub if configuration == 'sub-local' else work
                if configuration == 'libdir':
                    object_dir = work/'lib'
                    object_dir.mkdir()
                for name, source in [(a, 'a.o'), (b, 'b.o')]:
                    (object_dir/os.fsdecode(name)).write_bytes((root/source).read_bytes())
                names = [a, b]
                if configuration == 'dot-input':
                    names = [b'./'+name for name in names]
                if configuration == 'parent-input':
                    names = [b'../'+name for name in names]
                    work = sub
                if configuration == 'decoy':
                    decoy = b'a-decoy.o' if identity == 'ascii' else 'a-�.o'.encode()
                    (work/os.fsdecode(decoy)).write_bytes((root/'decoy.o').read_bytes())
                    names.append(decoy)
                archive = configuration in ['archive', 'thin']
                if archive:
                    archive_name = b'lib.a' if identity == 'ascii' else b'lib-\xff.a'
                    command = ['ar', 'crT' if configuration == 'thin' else 'cr', archive_name, a, b]
                    assert run(command, work)['status'] == 0
                    names = [archive_name]
                selected_name = (names[0]+b':*') if archive else names[0]
                basename = (archive_name+b':*') if archive else a
                selectors = [
                    ('none', b'*(.tag)'),
                    ('inner', b'*(EXCLUDE_FILE("'+selected_name+b'") .tag)'),
                    ('outer', b'EXCLUDE_FILE("'+selected_name+b'") *(.tag)'),
                    ('exact', b'"'+selected_name+b'"(.tag)'),
                ]
                if not args.quick:
                    for spelling, pattern in [
                        ('dot', b'./'+selected_name), ('glob', b'*/'+basename),
                        ('absolute', os.fsencode(object_dir)+b'/'+basename),
                    ]:
                        selectors += [
                            ('inner-'+spelling, b'*(EXCLUDE_FILE("'+pattern+b'") .tag)'),
                            ('outer-'+spelling, b'EXCLUDE_FILE("'+pattern+b'") *(.tag)'),
                            ('exact-'+spelling, b'"'+pattern+b'"(.tag)'),
                        ]
                for route in (['direct', 'include', 'positional'] if args.quick else ['direct', 'include', 'positional', 'positional-include']):
                    include = route in ['include', 'positional-include']
                    for label, selector in selectors:
                        body, layout = script(selector, None if configuration == 'argv' else names, include)
                        location = sub if configuration.startswith('sub-') else work
                        (location/'body.ld').write_bytes(body)
                        (location/'layout.ld').write_bytes(layout)
                        script_path = location/'layout.ld'
                        if configuration == 'absolute-script':
                            script_arg = os.fsencode(script_path)
                        else:
                            script_arg = os.fsencode(script_path.relative_to(work))
                            if configuration == 'dot-script':
                                script_arg = b'./'+script_arg
                        flags = [script_arg] if route.startswith('positional') else [b'-T', script_arg]
                        if configuration == 'libdir':
                            flags = [b'-Llib', *flags]
                        if configuration.startswith('sub-'):
                            flags = [b'-Lsub', *flags]
                        if archive:
                            flags = [b'--whole-archive', *flags, b'--no-whole-archive']
                        inputs = names if configuration == 'argv' else []
                        for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', lld)]:
                            row = dict(identity=identity, configuration=configuration, route=route,
                                       case=label, dialect=dialect, script_hex=layout.hex(), body_hex=body.hex(),
                                       selector_hex=selector.hex(), input_names_hex=[name.hex() for name in names] if configuration != 'argv' else [])
                            observed = []
                            for arm, linker in [('reference', reference), ('candidate', root/('ld' if dialect == 'gnu' else 'ld.lld'))]:
                                out = work/arm
                                out.unlink(missing_ok=True)
                                options = ['--no-fork', '--threads=1'] if arm == 'candidate' else []
                                argv = [linker, *options, *flags, root/'entry.o', *inputs, '-e', '_start', '-o', out]
                                result = run(argv, work)
                                result['output_exists'] = out.exists()
                                if result['status'] == 0:
                                    result['sections'] = payload(out)
                                    result['execution'] = subprocess.run([out], timeout=10).returncode
                                row[arm] = result
                                observed.append((result['status'] == 0, result.get('sections'), result.get('execution')))
                            row['mismatch'] = observed[0] != observed[1]
                            row['valid'] = observed[0][0] and observed[0][2] == 7
                            rows.append(row)
        # Keep one output/cache while both the exclusion spelling and native
        # input name change. Compare retained output with a separate fresh link.
        if not args.quick:
            work = root/'edits'
            work.mkdir()
            for dialect, reference in [('gnu', '/usr/bin/ld'), ('lld', lld)]:
                for route in ['direct', 'include', 'positional', 'positional-include']:
                    for index, (name, exclusion, value) in enumerate([
                        (b'a-\xff.o', b'a-\xff.o', 0x11),
                        (b'a-\xff.o', b'./a-\xff.o', 0x11),
                        (b'a-\xc3.o', b'./a-\xc3.o', 0x22),
                        ('a-�.o'.encode(), 'a-�.o'.encode(), 0x33),
                        (b'a-\xff.o', b'a-\xff.o', 0x22),
                    ]):
                        (work/'tag.s').write_text(f'.section .tag,"a"\n.byte {value}\n')
                        assert run(['clang', '-c', 'tag.s', '-o', name], work)['status'] == 0
                        (work/'b.o').write_bytes((root/'b.o').read_bytes())
                        selector = b'*(EXCLUDE_FILE("'+exclusion+b'") .tag)'
                        body, layout = script(selector, [name, b'b.o'], route in ['include', 'positional-include'])
                        (work/'body.ld').write_bytes(body)
                        (work/'layout.ld').write_bytes(layout)
                        flags = ['layout.ld'] if route.startswith('positional') else ['-T', 'layout.ld']
                        row = dict(dialect=dialect, route=route, case='edit', generation=index,
                                   script_hex=layout.hex(), body_hex=body.hex())
                        observed = []
                        for arm, linker, cache in [
                            ('reference', reference, 'off'),
                            ('fresh', root/('ld' if dialect == 'gnu' else 'ld.lld'), 'off'),
                            ('retained', root/('ld' if dialect == 'gnu' else 'ld.lld'), str(work/('cache-'+dialect+'-'+route))),
                        ]:
                            # Retained uses the same destination for every edit.
                            out = work/arm
                            if arm != 'retained':
                                out.unlink(missing_ok=True)
                            options = [] if arm == 'reference' else ['--no-fork', '--threads=1']
                            if arm == 'retained':
                                options += ['--incremental', '--stats']
                            argv = [linker, *options, *flags, root/'entry.o', '-e', '_start', '-o', out]
                            result = run(argv, work, cache)
                            if result['status'] == 0:
                                result['sections'] = payload(out)
                                result['execution'] = subprocess.run([out], timeout=10).returncode
                            if arm == 'retained':
                                cache_path = Path(cache)
                                result['cache_exists'] = cache_path.exists()
                                result['cache_bytes'] = cache_path.stat().st_size if cache_path.exists() else 0
                                warm = run(argv, work, cache)
                                result['warm'] = warm
                                if warm['status'] == 0:
                                    warm['sections'] = payload(out)
                                    warm['execution'] = subprocess.run([out], timeout=10).returncode
                            row[arm] = result
                            observed.append((result['status'] == 0, result.get('sections'), result.get('execution')))
                        row['valid'] = observed[0][0] and observed[0][2] == 7
                        warm = row['retained']['warm']
                        warm_observed = (warm['status'] == 0, warm.get('sections'), warm.get('execution'))
                        row['mismatch'] = not (observed[0] == observed[1] == observed[2] == warm_observed)
                        rows.append(row)
    report = dict(source=args.source, runner_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), binary=str(bald), binary_sha256=hashlib.sha256(bald.read_bytes()).hexdigest(),
                  references={p: dict(sha256=hashlib.sha256(Path(p).read_bytes()).hexdigest(), version=subprocess.run([p, '--version'], capture_output=True, text=True).stdout.strip()) for p in ['/usr/bin/ld', lld]},
                  pairs=len(rows), mismatches=sum(r['mismatch'] for r in rows),
                  invalid_reference_rows=sum(not r['valid'] for r in rows),
                  missing_cache_rows=sum(r['case'] == 'edit' and not (r['retained']['cache_exists'] and r['retained']['cache_bytes'] > 0) for r in rows), rows=rows)
    if args.baseline_report:
        data = args.baseline_report.read_bytes()
        if args.baseline_report.suffix == '.gz':
            data = gzip.decompress(data)
        baseline = json.loads(data)
        def identity(row):
            return tuple(row.get(k) for k in ['identity', 'configuration', 'route', 'case', 'dialect', 'generation'])
        def facts(row, arm):
            observed = row[arm]
            return (observed['status'] == 0, observed.get('sections'), observed.get('execution'))
        before = {identity(row): row for row in baseline['rows']}
        assert len(before) == len(rows) == len(baseline['rows'])
        for row in rows:
            previous = before[identity(row)]
            assert facts(row, 'reference') == facts(previous, 'reference'), row
            row['baseline_candidate'] = previous['candidate'] if 'candidate' in previous else previous['fresh']
            original = row.get('configuration') == 'bare' and row['route'] != 'positional-include' and row['case'] in ['none', 'inner', 'outer', 'exact']
            implicit_parent = row.get('configuration') in ['bare', 'dot-input', 'parent-input', 'archive', 'thin', 'decoy']
            exclusion = row['case'] == 'none' or row['case'].startswith(('inner', 'outer'))
            owned = original or (implicit_parent and exclusion and row['dialect'] == 'gnu' and row['route'].startswith('positional')) or row['case'] == 'edit'
            row['qualification'] = 'owned' if owned else 'control'
            arm = 'candidate' if 'candidate' in row else 'fresh'
            prior_arm = 'candidate' if 'candidate' in previous else 'fresh'
            row['new_mismatch'] = row['mismatch'] and not previous['mismatch']
            row['changed_unresolved'] = row['mismatch'] and facts(row, arm) != facts(previous, prior_arm)
            # A distinct literal file selector can itself load another input.
            # Keep that preexisting producer gap separate from matching the
            # existing INPUT entry under its correctly opened filename.
            selector = bytes.fromhex(row.get('selector_hex', ''))
            literal = selector[1:-len(b'"(.tag)')] if selector.startswith(b'"') and selector.endswith(b'"(.tag)') else None
            literal = literal if literal is not None and not any(c in literal for c in [b'*', b'?', b'[', b':']) else None
            alias = literal is not None and any(
                literal != name and os.path.normpath(literal) == os.path.normpath(name)
                for name in map(bytes.fromhex, row.get('input_names_hex', [])))
            expected = row['reference'].get('sections', {})
            actual = row[arm].get('sections', {})
            prior = previous[prior_arm].get('sections', {})
            row['independent_duplicate_input'] = bool(row['changed_unresolved'] and alias
                and expected.get('.chosen') == actual.get('.chosen')
                and expected.get('.other') == expected.get('.chosen', '') + actual.get('.other', '')
                and '.chosen' not in prior and prior.get('.other') == expected.get('.other'))
        report['baseline'] = dict(source=baseline['source'], binary_sha256=baseline['binary_sha256'], report_sha256=hashlib.sha256(args.baseline_report.read_bytes()).hexdigest())
        report['owned_rows'] = sum(r['qualification'] == 'owned' for r in rows)
        report['owned_mismatches'] = sum(r['qualification'] == 'owned' and r['mismatch'] for r in rows)
        report['new_mismatches'] = sum(r['new_mismatch'] for r in rows)
        report['changed_unresolved_rows'] = sum(r['changed_unresolved'] for r in rows)
        report['independent_duplicate_input_rows'] = sum(r['independent_duplicate_input'] for r in rows)
        report['unexplained_changed_rows'] = sum(r['changed_unresolved'] and not r['independent_duplicate_input'] for r in rows)
        report['baseline_mismatches'] = sum(r['qualification'] == 'control' and r['mismatch'] for r in rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, indent=2).encode()+b'\n'
    args.output.write_bytes(gzip.compress(data, mtime=0) if args.output.suffix == '.gz' else data)
    print(json.dumps({k: v for k, v in report.items() if k != 'rows'}))
    if not args.allow_mismatches:
        if args.baseline_report:
            assert report['owned_mismatches'] == 0, args.output
            assert report['new_mismatches'] == 0, args.output
            assert report['unexplained_changed_rows'] == 0, args.output
        else:
            assert report['mismatches'] == 0, args.output
        assert report['invalid_reference_rows'] == 0, args.output
        assert report['missing_cache_rows'] == 0, args.output


if __name__ == '__main__':
    main()
