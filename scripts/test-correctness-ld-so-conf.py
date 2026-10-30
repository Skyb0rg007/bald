#!/usr/bin/env python3
"""F290/F291 full GNU dependency links, native paths, retained edits and controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bald', type=Path)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--valgrind', default='valgrind')
    args = parser.parse_args()
    assert args.reference_only or args.bald, '--bald required'
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=False)
    candidate = args.bald.resolve() if args.bald else None
    records = []
    environment = dict(os.environ, LC_ALL='C.UTF-8', BALD_CACHE='off')
    environment.pop('LD_LIBRARY_PATH', None)
    environment.pop('LD_RUN_PATH', None)

    def run(command, env=None, check=False):
        argv = [os.fsencode(x) for x in command]
        p = subprocess.run(argv, cwd=work, env=environment | (env or {}), capture_output=True, timeout=90)
        records.append(dict(argv_hex=[x.hex() for x in argv], status=p.returncode,
                            stderr=p.stderr.decode(errors='backslashreplace')))
        if check:
            assert p.returncode == 0, records[-1]
        return p

    def write(path, data):
        path = os.fsencode(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            f.write(data)

    def assembly(name, body):
        path = work / (name + '.s')
        path.write_text(body)
        run(['clang', '-c', path, '-o', path.with_suffix('.o')], check=True)
        return path.with_suffix('.o')

    dep = assembly('dep', '.text\n.globl dep\n.type dep,@function\ndep: mov $11,%eax\nret\n')
    bad = assembly('bad', '.text\n.globl wrong\n.type wrong,@function\nwrong: ret\n')
    user = assembly('user', '.text\n.globl user\n.type user,@function\nuser: jmp dep@PLT\n')
    entry = assembly('main', '.text\n.globl _start\n_start: call user@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
    guard = assembly('guard', '.text\n.globl _start\n_start: xor %edi,%edi\nmov $60,%eax\nsyscall\n')
    fixtures = work / 'fixtures'
    fixtures.mkdir()
    for stem, obj in [('good', dep), ('bad', bad)]:
        run(['ld', '-shared', '-soname', 'libdep.so', '-o', fixtures/(stem+'.so'), obj], check=True)
    run(['ld', '-shared', '-soname', 'libuser.so', '-o', work/'libuser.so', user, fixtures/'good.so'], check=True)
    tail = assembly('tail', '.text\n.globl tail\n.type tail,@function\ntail: mov $11,%eax\nret\n')
    transitive = assembly('transitive', '.text\n.globl dep\n.type dep,@function\ndep: jmp tail@PLT\n')
    run(['ld', '-shared', '-soname', 'libtail.so', '-o', fixtures/'libtail.so', tail], check=True)
    run(['ld', '-shared', '-soname', 'libdep.so', '-rpath', '$ORIGIN', '-o', fixtures/'transitive.so',
         transitive, fixtures/'libtail.so'], check=True)

    def case(label, config, files=(), directory=b'/customlib', transitive=False):
        root = work / label / 'root'
        write(root/'etc/ld.so.conf', config)
        for name, contents in files:
            write(os.fsencode(root/'etc')+b'/'+name, contents)
        good_dir = os.fsencode(root)+directory
        os.makedirs(good_dir, exist_ok=True)
        shutil.copyfile(fixtures/('transitive.so' if transitive else 'good.so'), good_dir+b'/libdep.so')
        if transitive:
            shutil.copyfile(fixtures/'libtail.so', good_dir+b'/libtail.so')
        bad_dir = root/'bad'
        bad_dir.mkdir()
        shutil.copyfile(fixtures/'bad.so', bad_dir/'libdep.so')
        # Existing wrong-path decoy distinguishes exact bytes from lossy aliases.
        replacement = directory.decode(errors='replace').encode()
        if replacement != directory:
            decoy = os.fsencode(root)+replacement
            os.makedirs(decoy, exist_ok=True)
            shutil.copyfile(fixtures/'bad.so', decoy+b'/libdep.so')
        return root, good_dir

    def flags(root):
        return ['--sysroot='+str(root), '--no-allow-shlib-undefined',
                '--dynamic-linker=/lib64/ld-linux-x86-64.so.2']

    def link(binary, root, out, warm=False, locale='C.UTF-8', inputs=None, incremental=False):
        command = [binary]
        if binary != 'ld':
            command += ['--no-fork', '--threads=1']
        if warm or incremental:
            command += ['--incremental']
        if warm:
            command += ['--stats']
        return run([*command, *flags(root), '-o', out, *(inputs or [entry, work/'libuser.so'])],
                   {'BALD_CACHE': str(root.parent/'cache') if warm else 'off', 'LC_ALL': locale})

    def execute(out, directory):
        result = run([out], {'LD_LIBRARY_PATH': os.fsdecode(os.fsencode(work)+b':'+directory)})
        assert result.returncode == 11, records[-1]
        header = run(['llvm-readobj', '--file-headers', '--needed-libs', out], check=True).stdout
        assert b'elf64-x86-64' in header and b'libuser.so' in header, header

    definitions = []
    for label, pattern, include in [
        ('literal', b'conf.d/a.conf', b'conf.d/a.conf'),
        ('star', b'conf.d/*.conf', b'conf.d/a.conf'),
        ('question', b'conf.d/?.conf', b'conf.d/a.conf'),
        ('set', b'conf.d/[ab].conf', b'conf.d/a.conf'),
        ('range', b'conf.d/[a-z].conf', b'conf.d/a.conf'),
        ('negation', b'conf.d/[!z].conf', b'conf.d/a.conf'),
        ('caret-negation', b'conf.d/[^z].conf', b'conf.d/a.conf'),
        ('class', b'conf.d/[[:alpha:]].conf', b'conf.d/a.conf'),
        ('directory-star', b'conf.*/a.conf', b'conf.d/a.conf'),
        ('directory-question', b'conf.?/a.conf', b'conf.d/a.conf'),
        ('directory-set', b'conf.[de]/a.conf', b'conf.d/a.conf'),
        ('several-components', b'conf.[ab]/sub?/[!z].conf', b'conf.a/sub1/a.conf'),
        ('escaped-star', b'conf.d/literal\\*.conf', b'conf.d/literal*.conf'),
        ('escaped-separator', b'conf.d\\/a.conf', b'conf.d/a.conf'),
        ('escaped-backslash', b'conf.d/a\\\\b.conf', b'conf.d/a\\b.conf'),
        ('escaped-brackets', b'conf.d/\\[a\\].conf', b'conf.d/[a].conf'),
        ('unclosed-bracket', b'conf.d/[a.conf', b'conf.d/[a.conf'),
        ('hidden-explicit', b'conf.d/\\.hidden.conf', b'conf.d/.hidden.conf'),
        ('unicode-question', b'conf.d/?.conf', 'conf.d/é.conf'.encode()),
        ('raw-glob-ff', b'conf.d/*.conf', b'conf.d/a\xff.conf'),
        ('raw-glob-c3', b'conf.d/*.conf', b'conf.d/a\xc3.conf'),
        ('raw-literal', b'conf.d/a\xff.conf', b'conf.d/a\xff.conf'),
        ('raw-directory-component', b'conf.\xff/*.conf', b'conf.\xff/a.conf'),
        ('raw-directory-glob', b'conf.*/a.conf', b'conf.\xff/a.conf'),
    ]:
        definitions.append((label, b'include '+pattern+b'\n', [(include, b'/customlib\n')], b'/customlib', True, 'C.UTF-8', False))
    for label, directory in [('direct', b'/customlib'), ('unicode-dir', '/raw\u00a0'.encode()),
                              ('raw-dir-ff', b'/raw\xff'), ('raw-dir-c3', b'/raw\xc3')]:
        definitions.append((label, directory+b'\n', [], directory, True, 'C.UTF-8', False))
    definitions += [
        ('raw-origin', b'/raw\xff\n', [], b'/raw\xff', True, 'C.UTF-8', True),
        ('raw-include-decoy', b'include a\xff.conf\n', [(b'a\xff.conf', b'/customlib\n'), ('a\ufffd.conf'.encode(), b'/bad\n')], b'/customlib', True, 'C.UTF-8', False),
        ('sorted', b'include conf.d/*.conf\n', [(b'conf.d/b.conf', b'/bad\n'), (b'conf.d/a.conf', b'/customlib\n')], b'/customlib', True, 'C.UTF-8', False),
        ('encounter-order', b'include b.conf\ninclude a.conf\n', [(b'a.conf', b'/bad\n'), (b'b.conf', b'/customlib\n')], b'/customlib', True, 'C.UTF-8', False),
        ('nested', b'include conf.*/top.conf\n', [(b'conf.a/top.conf', b'include ../nested/[a-z].conf\n'), (b'nested/a.conf', b'/customlib\n')], b'/customlib', True, 'C.UTF-8', False),
        ('missing-include', b'include absent/*.conf\n', [], b'/customlib', False, 'C.UTF-8', False),
        ('hidden-wildcard', b'include *.conf\n', [(b'.hidden.conf', b'/customlib\n')], b'/customlib', False, 'C.UTF-8', False),
        ('unicode-question-C', b'include conf.d/?.conf\n', [('conf.d/é.conf'.encode(), b'/customlib\n')], b'/customlib', False, 'C', False),
    ]
    # Beyond the previous silent depth-16 cutoff, still a small valid include tree.
    chain = [(f'{n}.conf'.encode(), f'include {n+1}.conf\n'.encode()) for n in range(24)]
    chain.append((b'24.conf', b'/customlib\n'))
    definitions.append(('depth-25', b'include 0.conf\n', chain, b'/customlib', True, 'C.UTF-8', False))
    outcomes = []
    literal = None
    for label, config, files, directory, good, locale, transitive in definitions:
        root, runtime = case(label, config, files, directory, transitive)
        reference = root.parent/'reference'
        ref = link('ld', root, reference, locale=locale)
        assert (ref.returncode == 0) == good, (label, records[-1])
        if good:
            execute(reference, runtime)
        result = {'label': label, 'expected_success': good, 'reference_status': ref.returncode}
        if candidate:
            image = root.parent/'candidate'
            cand = link(candidate, root, image, locale=locale)
            assert (cand.returncode == 0) == good, (label, records[-1])
            if good:
                execute(image, runtime)
            else:
                assert not image.exists(), label
            result['candidate_status'] = cand.returncode
        outcomes.append(result)
        if label == 'literal':
            literal = (root, runtime)

    # A direct script DSO also needs native provenance for its own $ORIGIN.
    direct_root = work / 'direct-native-origin' / 'root'
    direct_dir = os.fsencode(direct_root) + b'/raw\xff'
    os.makedirs(direct_dir)
    shutil.copyfile(fixtures/'good.so', direct_dir+b'/libdep.so')
    direct_dso = direct_dir+b'/libuser.so'
    run(['ld', '-shared', '-soname', 'libuser.so', '-rpath', '$ORIGIN', '-o',
         direct_dso, user, fixtures/'good.so'], check=True)
    script = direct_root.parent/'input.ld'
    script.write_bytes(b'INPUT ( "'+direct_dso+b'" )\n')
    for arm, binary in [('reference', 'ld'), *([('candidate', candidate)] if candidate else [])]:
        out = direct_root.parent/arm
        result = link(binary, direct_root, out, inputs=[entry, script])
        assert result.returncode == 0, records[-1]
        execute(out, direct_dir)
    outcomes.append({'label': 'direct-native-origin', 'expected_success': True})

    def retained(root, runtime, good):
        if good:
            time.sleep(0.03)  # Let the existing 25ms cache race window settle.
        out = root.parent/'retained'
        fresh = root.parent/'fresh'
        old = out.read_bytes() if out.exists() else None
        warm = link(candidate, root, out, warm=True)
        cold = link(candidate, root, fresh, incremental=True)
        assert (warm.returncode == 0) == good == (cold.returncode == 0), records[-2:]
        if good:
            assert out.read_bytes() == fresh.read_bytes()
            execute(out, runtime)
        elif old is not None and out.exists():
            # GNU failure cleanup may remove an existing output.
            assert out.read_bytes() == old
        return warm.stderr

    if candidate and not args.reference_only:
        root, runtime = case('edits', b'include conf.*/[a-z].conf\n', [(b'conf.b/b.conf', b'/customlib\n')])
        (root/'etc/conf.a').mkdir()
        for _ in range(2):
            stable = retained(root, runtime, True)
        assert b'null-link:' in stable, stable
        early = root/'etc/conf.a/a.conf'
        early.write_bytes(b'/bad\n')
        retained(root, runtime, False)
        early.unlink()
        retained(root, runtime, True)
        (root/'etc/conf.0').mkdir()
        (root/'etc/conf.0/a.conf').write_bytes(b'/bad\n')
        retained(root, runtime, False)
        shutil.rmtree(root/'etc/conf.0')
        retained(root, runtime, True)
        for content, good in [(b'/bad\n', False), (b'/customlib\n', True)]:
            (root/'etc/conf.b/b.conf').write_bytes(content)
            retained(root, runtime, good)
        raw, runtime = case('raw-edits', b'/raw\xff\n', directory=b'/raw\xff')
        for _ in range(2):
            assert b'null-link:' not in retained(raw, runtime, True)
        for source, good in [('bad.so', False), ('good.so', True)]:
            shutil.copyfile(fixtures/source, runtime+b'/libdep.so')
            log = retained(raw, runtime, good)
            assert b'null-link:' not in log
        # Missing/recursive includes fail without replacing surviving output bytes.
        (root/'etc/ld.so.conf').write_bytes(b'include cycle.conf\n')
        (root/'etc/cycle.conf').write_bytes(b'include cycle.conf\n')
        log = retained(root, runtime, False)
        assert b'128 levels' in log

    performance = None
    if args.baseline:
        assert candidate and literal
        root, runtime = literal
        performance = {'hashes': {}, 'cases': []}
        for arm, binary in [('baseline', args.baseline.resolve()), ('candidate', candidate)]:
            performance['hashes'][arm] = hashlib.sha256(binary.read_bytes()).hexdigest()
        for label, inputs, extra, execution_path in [
            ('ordinary-guard', [guard], [], None),
            ('literal-config', [entry, work/'libuser.so'], flags(root), runtime),
        ]:
            row = {'case': label, 'instructions': {'baseline': [], 'candidate': []}, 'output_hashes': {}}
            for pair in range(3):
                for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
                    binary = args.baseline.resolve() if arm == 'baseline' else candidate
                    count = work/f'{label}-{pair}-{arm}.callgrind'
                    out = work/'performance-out'
                    run([args.valgrind, '--tool=callgrind', '--quiet', '--callgrind-out-file='+str(count),
                         binary, '--no-fork', '--threads=1', *extra, '-o', out, *inputs], check=True)
                    digest = hashlib.sha256(out.read_bytes()).hexdigest()
                    assert row['output_hashes'].setdefault(arm, digest) == digest
                    if execution_path:
                        execute(out, execution_path)
                    else:
                        run([out], check=True)
                    total = next(int(line.split()[1]) for line in count.read_text().splitlines() if line.startswith('summary:'))
                    row['instructions'][arm].append(total)
            assert len(set(row['output_hashes'].values())) == 1, row
            row['candidate_over_baseline'] = sum(row['instructions']['candidate']) / sum(row['instructions']['baseline'])
            performance['cases'].append(row)
            print(label, row['candidate_over_baseline'], flush=True)
    report = {'cases': outcomes, 'commands': records, 'performance': performance,
              'gnu_version': run(['ld', '--version'], check=True).stdout.decode(),
              'harness_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'candidate_sha256': hashlib.sha256(candidate.read_bytes()).hexdigest() if candidate else None}
    (work/'evidence.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{len(outcomes)} complete reference cases pass' + ('; retained edits pass' if candidate else '; reference-only'), flush=True)


if __name__ == '__main__':
    main()
