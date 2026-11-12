#!/usr/bin/env python3
"""Root-only preparation/build of 173 unchanged original audit methods.

Run only after capturing the E1 production CLI and restoring runtime tools.
This script builds harnesses, never runs methods. No test flags/assertions or
inline fixtures are rewritten. Only documented installation paths
are adapted. Original E1 suite bytes and the protected CLI alias are restored.
"""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

SOURCE = 'e1da8ffbc22711df50b282ed4226bdfb35978d68'
NEW_SOURCE = '5fa9ca992b424674d9fefae0277256ae286544cb'
REPO = Path('/workspace/bald')
RECORDS = REPO / 'docs/audit34/open25-integration-2026-11-11'
WORK = Path('/tmp/open46-debug-build')
TARGET = Path('/dev/shm/open31-opt-target')
BASELINE = Path('/dev/shm/open31-baseline-e1-optimized-bald')
REPLACEMENTS = {
    '/opt/bald-test/binutils-2.44/bin/ld': '/usr/bin/ld',
    '/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld': '/workspace/.bald-tools/cross-binutils-2.44/usr/bin/aarch64-linux-gnu-ld',
    '/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld': '/workspace/tooling/open53-riscv/usr/bin/riscv64-linux-gnu-ld',
    '/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld': '/usr/bin/ld',
    '/usr/aarch64-linux-gnu': '/workspace/tooling/r17-expanded/usr/aarch64-linux-gnu',
    '/usr/riscv64-linux-gnu': '/workspace/tooling/open53-riscv/usr/riscv64-linux-gnu',
}

def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def read(path):
    return json.loads(Path(path).read_text())

def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + '\n')

def git(*args):
    return subprocess.check_output(['git', *args], cwd=WORK)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', default='/dev/shm/open31-original-harness-build')
    args = parser.parse_args()
    out = Path(args.out)
    assert not out.exists(), 'Retain every attempt; use a new --out directory.'
    assert git('rev-parse', 'HEAD').decode().strip() == SOURCE
    assert BASELINE.is_file() and BASELINE.stat().st_nlink == 1
    alias = TARGET / 'ci-test/bald'
    assert alias.is_symlink() and alias.resolve(strict=True) == BASELINE
    baseline_sha = sha(BASELINE)
    baseline_stat = BASELINE.stat()
    start = read('/tmp/open31-baseline-start.json')
    assert start['source'] == SOURCE
    production = start['full_production_sha256']
    assert all(sha(WORK / name) == digest for name, digest in production.items())

    prior = read(RECORDS / 'functional-plan.json')
    new = read('/tmp/latest-open-count-new-plan.json')
    manifest = read(RECORDS / 'canonical-harness-source-manifest.json')
    assert len(prior['methods']) == 140 and len(new['methods']) == 33
    assert new['source'] == NEW_SOURCE
    methods = prior['methods'] + new['methods']
    identities = {row['suite'] + '::' + row['method'] for row in methods}
    assert len(identities) == 173
    suites = sorted({row['suite'] for row in methods})
    assert len(suites) == 52 and len(manifest['file_sha256']) == 44
    source_for = dict(manifest['file_source_commit'])
    for row in new['methods']:
        source_for['crates/bald/tests/' + row['suite'] + '.rs'] = NEW_SOURCE
    assert len(source_for) == 52
    case_env = read(RECORDS / 'functional-case-environment.json')
    new_case_env = read('/tmp/main5fa-new-case-env.json')
    assert len(case_env) == 4 and len(new_case_env) == 20
    assert not set(case_env) & set(new_case_env)
    case_env.update(new_case_env)
    assert len(case_env) == 24 and set(case_env) <= identities
    assert set(new_case_env) == {
        row['suite'] + '::' + row['method'] for row in new['methods']
        if row['method'].startswith('gnu_') and row['suite'] != 'audit42_script'
    }
    out.mkdir(parents=True)
    frozen = out / 'frozen-originals'
    e1_saved = out / 'e1-restoration'
    adapted_dir = out / 'compiled-sources'
    for directory in [frozen, e1_saved, adapted_dir]:
        directory.mkdir()
    write(out / 'mandatory-173-plan.json', {'source': SOURCE, 'methods': methods})
    write(out / 'old-140-plan.json', prior)
    write(out / 'new-33-plan.json', new)
    write(out / 'case-environment.json', case_env)
    runtime_fields = {name: value for name, value in os.environ.items()
                      if name.startswith(('BALD_', 'WINE', 'LLVM_', 'CARGO_'))
                      or name in ['PATH', 'LD_LIBRARY_PATH', 'CXX', 'TMPDIR', 'RAYON_NUM_THREADS', 'RUST_TEST_THREADS']}
    required_prefixes = ['/dev/shm/open-count-cdc-ar/bin', '/dev/shm/open46-i686-gcc/bin',
                         '/tmp/open53-runtime-bin', '/dev/shm/current-open-gxx/bin']
    runtime = {
        'inherited_environment': runtime_fields,
        'source_environment_script': '/tmp/open35-functional-env.sh',
        'required_global_path_prefixes': required_prefixes,
        'case_path_prefixes': sorted({p for row in case_env.values() for p in row['path_prefix']}),
        'sh4_sysroot_selector': {'variable': 'BALD_TEST_SYSROOT_PREFIX',
                                'value': '/workspace/tooling/open53-dso-runtime',
                                'resolved_sh4_sysroot': '/workspace/tooling/open53-dso-runtime/usr/sh4-linux-gnu'},
        'reset_paths_reconstructed_by_root_separately': True,
        'all_173_methods_mandatory_no_skip_credit': True,
        'sdk_policy': 'Old four overrides retained exactly: three GCC13 and one CET GCC14; twenty new GNU LTO methods use authentic GCC13.',
    }
    runtime['prerequisite_files'] = {
        str(path): {'exists': path.is_file(), 'sha256': sha(path) if path.is_file() else None}
        for path in [
            Path('/tmp/open31-inherited-sdk-receipt.json'),
            Path('/dev/shm/open35-reference-sdk/sdk-receipt.json'),
            Path('/dev/shm/open35-reference-sdk/bin-gcc13/gcc'),
            Path('/dev/shm/open35-reference-sdk/bin-gcc13/ar'),
            Path('/dev/shm/open35-reference-sdk/bin-cet-gcc14/gcc'),
            Path('/dev/shm/open-count-cdc-ar/bin/ar'),
            *map(Path, ['/tmp/open35-functional-env.sh', '/tmp/r17-expanded-env.sh',
                        '/tmp/round14-final5-env.sh', '/tmp/round14-final3-env.sh',
                        '/tmp/round14-env.sh', '/tmp/remaining13-env.sh',
                        '/tmp/open53-env.sh', '/tmp/open100-env.sh']),
        ]
    }
    write(out / 'runtime-requirements.json', runtime)
    (out / 'runtime-env.sh').write_text(
        'source /tmp/open35-functional-env.sh\n'
        'export BALD_TEST_SYSROOT_PREFIX=/workspace/tooling/open53-dso-runtime\n'
        'export TMPDIR=/dev/shm RAYON_NUM_THREADS=1 RUST_TEST_THREADS=1\n'
        'unset BALD_CACHE\n')

    saved = {}
    receipt = dict(source=SOURCE, worktree=str(WORK), target=str(TARGET), baseline=str(BASELINE),
                   baseline_sha256=baseline_sha, count=173, suites=52, adapters=[], status='preparing',
                   helper_policy='All helper crates remain exact E1; only whole named suite files are overlaid.')
    receipt['builder_script_sha256'] = sha(__file__)
    receipt['input_manifests_sha256'] = {
        str(path): sha(path) for path in [
            RECORDS / 'functional-plan.json', RECORDS / 'canonical-harness-source-manifest.json',
            RECORDS / 'functional-case-environment.json', Path('/tmp/main5fa-new-case-env.json'),
            Path('/tmp/latest-open-count-new-plan.json'), Path('/tmp/open31-baseline-start.json'),
        ]
    }
    command = ['cargo', 'test', '-p', 'bald', '--profile', 'ci-test', '--no-run', '--message-format=json']
    for suite in suites:
        command += ['--test', suite]
    receipt['command'] = command
    write(out / 'receipt.json', receipt)
    artifact_rows = []
    try:
        for suite in suites:
            name = 'crates/bald/tests/' + suite + '.rs'
            path = WORK / name
            e1 = path.read_bytes()
            assert e1 == git('show', SOURCE + ':' + name), name + ': current E1 bytes changed'
            original = git('show', source_for[name] + ':' + name)
            if name in manifest['file_sha256']:
                assert sha_bytes(original) == manifest['file_sha256'][name], name
            else:
                assert original == e1, name + ': new suite differs between 5fa and E1'
            adapted = original
            substitutions = []
            for old_path, installed_path in REPLACEMENTS.items():
                count = adapted.count(old_path.encode())
                adapted = adapted.replace(old_path.encode(), installed_path.encode())
                if count:
                    substitutions.append(dict(original=old_path, installed=installed_path, count=count))
            saved[path] = e1
            (e1_saved / path.name).write_bytes(e1)
            (frozen / path.name).write_bytes(original)
            (adapted_dir / path.name).write_bytes(adapted)
            receipt['adapters'].append(dict(
                suite=suite, path=name, original_source=source_for[name],
                e1_sha256=sha_bytes(e1), original_sha256=sha_bytes(original),
                compiled_sha256=sha_bytes(adapted), replacements=substitutions,
                diff=''.join(difflib.unified_diff(original.decode().splitlines(True), adapted.decode().splitlines(True))),
                e1_to_original_diff=''.join(difflib.unified_diff(e1.decode().splitlines(True), original.decode().splitlines(True))),
            ))
            path.write_bytes(adapted)
        receipt['status'] = 'building'
        write(out / 'receipt.json', receipt)
        alias.unlink()  # Cargo must never write through the protected baseline symlink.
        env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET))
        env.pop('BALD_CACHE', None)
        with (out / 'cargo.jsonl').open('wb') as stdout, (out / 'cargo.log').open('wb') as stderr:
            result = subprocess.run(command, cwd=WORK, env=env, stdout=stdout, stderr=stderr)
        receipt['returncode'] = result.returncode
        assert result.returncode == 0, 'Harness compile failed; retain logs and diagnose helpers at E1.'
        rows = [json.loads(line) for line in (out / 'cargo.jsonl').read_text().splitlines() if line.startswith('{')]
        private_dir = out / 'harnesses'
        private_dir.mkdir()
        for suite in suites:
            matches = [row for row in rows if row.get('reason') == 'compiler-artifact'
                       and row.get('target', {}).get('name') == suite and row.get('executable')]
            assert len(matches) == 1, (suite, matches)
            executable = Path(matches[0]['executable'])
            private = private_dir / suite
            shutil.copy2(executable, private)
            private.chmod(0o555)
            assert private.stat().st_nlink == 1
            artifact_rows.append(dict(suite=suite, executable=str(private), sha256=sha(private),
                                      cargo_executable=str(executable), original_source=source_for['crates/bald/tests/' + suite + '.rs']))
        write(out / 'artifact-map.json', artifact_rows)
        receipt['status'] = 'built; original methods still require execution'
    finally:
        for path, data in saved.items():
            path.write_bytes(data)
        receipt['e1_suite_bytes_restored'] = all(path.read_bytes() == data for path, data in saved.items())
        # Discard only links to Cargo's generated CLI. It is not the qualified baseline.
        removed = []
        if alias.is_symlink():
            assert alias.resolve(strict=True) == BASELINE
        elif alias.exists():
            generated = alias.stat()
            assert (generated.st_dev, generated.st_ino) != (baseline_stat.st_dev, baseline_stat.st_ino)
            for path in [alias, *(TARGET / 'ci-test/deps').glob('bald-*')]:
                if path.is_file() and not path.is_symlink():
                    stat = path.stat()
                    if (stat.st_dev, stat.st_ino) == (generated.st_dev, generated.st_ino):
                        path.unlink()
                        removed.append(str(path))
        if not alias.is_symlink():
            assert not alias.exists()
            alias.symlink_to(BASELINE)
        receipt['discarded_generated_cli_links'] = removed
        receipt['baseline_bytes_unchanged'] = sha(BASELINE) == baseline_sha
        receipt['baseline_inode_unchanged'] = BASELINE.stat().st_ino == baseline_stat.st_ino
        receipt['baseline_private_link_count'] = BASELINE.stat().st_nlink
        receipt['production_and_helpers_exact_e1_after_restore'] = all(
            sha(WORK / name) == digest for name, digest in production.items())
        receipt['outputs_sha256'] = {
            str(path.relative_to(out)): sha(path) for path in out.rglob('*')
            if path.is_file() and path != out / 'receipt.json'
        }
        write(out / 'receipt.json', receipt)
        assert receipt['e1_suite_bytes_restored'] and receipt['baseline_bytes_unchanged']
        assert receipt['baseline_inode_unchanged'] and receipt['baseline_private_link_count'] == 1
        assert receipt['production_and_helpers_exact_e1_after_restore']
    print(json.dumps(dict(out=str(out), methods=173, suites=len(artifact_rows), status=receipt['status'])))

if __name__ == '__main__':
    main()
