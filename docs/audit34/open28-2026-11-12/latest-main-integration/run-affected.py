#!/usr/bin/env python3
"""Root-only actual affected-package execution; preparation writes this file only."""
import argparse, datetime, hashlib, json, os, re, signal, subprocess, traceback
from pathlib import Path

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--records', type=Path, required=True)
p.add_argument('--binary', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
a = p.parse_args()
records = a.records.resolve(strict=True)
binary = a.binary.resolve(strict=True)
out = a.out.absolute()
out.mkdir(parents=True, exist_ok=False)
root = Path('/workspace/bald')
producer = Path('/tmp/open46-debug-build')
target = Path('/dev/shm/open31-integration-opt-target')
sha = lambda path: hashlib.file_digest(Path(path).open('rb'), 'sha256').hexdigest()
read = lambda path: json.loads(Path(path).read_text())
summary_re = re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;', re.M)
packages = ['bald-elf-archive-patch', 'bald-elf-replace-old', 'bald-input-patch-bytes', 'bald-got-reach', 'bald-layout-bin-merge-dedup', 'bald-output-prepare', 'bald-output']
methods = ['first_null_member_proofs_survive_without_activating_replacement_geometry', 'ordinary_nulls_preserve_member_proofs_with_and_without_output_restoration', 'ordinary_null_after_a_patch_does_not_revive_stale_member_proofs']
report = dict(format='open28-postmerge-tests-v1', status='running', source=None, binary=str(binary), binary_sha256=None, test_environment={'CARGO_BIN_EXE_bald': str(binary)}, source_and_binary_guards_verified_before_after=False, build_batches=[], results=[], started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
def save():
    temp = out/'report.json.tmp'
    temp.write_text(json.dumps(report, indent=2)+'\n')
    temp.replace(out/'report.json')
def production(name):
    return (name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'build.rs') or name.startswith(('.cargo/', 'third-party/')) or '/src/' in name or name.endswith(('/Cargo.toml', '/build.rs')) or name.startswith('crates/') and not any(part in {'tests', 'benches', 'examples'} for part in name.split('/')[2:]))
def git(tree, *args):
    return subprocess.check_output(['git', *args], cwd=tree, text=True).strip()
def execute(command, cwd, label, timeout):
    stdout, stderr = out/(label+'.stdout'), out/(label+'.stderr')
    timed_out = False
    with stdout.open('xb') as so, stderr.open('xb') as se:
        child = subprocess.Popen(command, cwd=cwd, env=env, stdout=so, stderr=se, start_new_session=True)
        try:
            rc = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            rc = child.wait()
    return dict(command=command, cwd=str(cwd), returncode=rc, stdout=str(stdout), stdout_sha256=sha(stdout), stderr=str(stderr), stderr_sha256=sha(stderr), timed_out=timed_out)
try:
    save()
    candidate = read(records/'candidate-build-receipt.json')
    baseline = read(records/'baseline-build-receipt.json')
    source = candidate['qualified_source_commit']
    assert candidate['candidate_build_status'] == 'ready'
    assert binary == Path(candidate['candidate_binary']).resolve(strict=True)
    assert sha(binary) == candidate['candidate_binary_sha256'] and binary.stat().st_nlink == 1
    digest = sha(binary)
    report.update(source=source, binary_sha256=digest)
    full = dict(baseline['baseline_production_file_sha256'])
    extension = records/'baseline-build-inputs-extension.json'
    if extension.exists():
        extra = read(extension)
        assert extra['baseline_source'] == baseline['baseline_source']
        assert all(extra['full_production_file_sha256'][name] == value for name, value in full.items())
        full = dict(extra['full_production_file_sha256'])
    for name, value in candidate['production_file_sha256'].items():
        if value is None:
            full.pop(name, None)
        else:
            full[name] = value
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BIN_EXE_bald=str(binary))
    executed = {}
    guards = 0
    def guard():
        global guards
        assert sha(binary) == digest and binary.stat().st_nlink == 1
        for tree in [root, producer]:
            assert git(tree, 'rev-parse', 'HEAD') == source, ('source HEAD changed', str(tree))
            tracked = git(tree, 'ls-tree', '-r', '--name-only', source).splitlines()
            assert {name for name in tracked if production(name)} == set(full)
            assert all(sha(tree/name) == value for name, value in full.items()), ('production bytes changed', str(tree))
            assert not [name for name in git(tree, 'ls-files', '--others', '--exclude-standard').splitlines() if production(name)]
        for path, value in executed.items():
            assert sha(path) == value, ('executed test artifact changed', path)
        guards += 1
    guard()
    def build(name, selector, wanted, selected):
        guard()
        # Remove only a generated alias before Cargo can link a new CLI through it.
        alias = target/'ci-test/bald'
        if name == 'cli' and alias.is_symlink():
            assert alias.resolve(strict=True) == binary
            alias.unlink()
            guard()
        command = ['cargo', 'test', '--locked', '--profile', 'ci-test', '--no-run', *selector, '--message-format=json']
        for package in selected:
            command += ['-p', package]
        row = dict(name=name, artifacts=[])
        report['build_batches'].append(row)
        row.update(execute(command, producer, name+'-compile', 3600))
        messages = []
        for line in Path(row['stdout']).read_text().splitlines():
            try:
                messages.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        row['build_finished'] = [m['success'] for m in messages if m.get('reason') == 'build-finished']
        errors = [m for m in messages if m.get('reason') == 'compiler-message' and m.get('message', {}).get('level') == 'error']
        for m in messages:
            if m.get('reason') == 'compiler-artifact' and m.get('package_id', '').startswith('path+file://'):
                assert m['manifest_path'].startswith(str(producer)+'/')
                if m.get('profile', {}).get('test') and m.get('executable'):
                    row['artifacts'].append(m)
        save()
        assert row['returncode'] == 0 and not row['timed_out'] and row['build_finished'] == [True] and not errors
        found = {}
        for artifact in row['artifacts']:
            key = Path(artifact['manifest_path']).parent.name, artifact['target']['name']
            assert key in wanted and key not in found, ('unexpected test compiler artifact', key)
            found[key] = artifact
        assert set(found) == set(wanted)
        guard()
        return found
    def test(batch, package, target_name, artifact, method=None):
        guard()
        exe = Path(artifact['executable']).resolve(strict=True)
        exe_sha = sha(exe)
        command = [str(exe), *([method, '--exact'] if method else []), '--test-threads=1']
        row = dict(batch=batch, package=package, target_name=target_name, method=method, executable=str(exe), executable_sha256=exe_sha)
        report['results'].append(row)
        cwd = producer/'crates'/package
        row.update(execute(command, cwd, f'test-{len(report["results"]):02d}', 900))
        text = Path(row['stdout']).read_text()
        row['summaries'] = [dict(status=m[0], passed=int(m[1]), failed=int(m[2]), ignored=int(m[3]), measured=int(m[4]), filtered=int(m[5])) for m in summary_re.findall(text)]
        save()
        assert row['returncode'] == 0 and not row['timed_out'] and len(row['summaries']) == 1
        s = row['summaries'][0]
        assert s['status'] == 'ok' and s['failed'] == 0
        if method:
            assert s['passed'] == 1 and s['ignored'] == 0 and ('test '+method+' ... ok') in text
        else:
            assert s['filtered'] == 0
        assert sha(exe) == exe_sha
        executed[str(exe)] = exe_sha
        guard()
    wanted = [(name, name.replace('-', '_')) for name in packages]
    libs = build('libraries', ['--lib'], wanted, packages)
    for package, name in wanted:
        test('libraries', package, name, libs[package, name])
    wanted = [('bald-input-patch-bytes', 'medium_candidates'), ('bald-output-prepare', 'sparse')]
    integrations = build('integrations', ['--test', 'medium_candidates', '--test', 'sparse'], wanted, packages)
    for package, name in wanted:
        test('integrations', package, name, integrations[package, name])
    cli = build('cli', ['--test', 'elf_replace'], [('bald', 'elf_replace')], ['bald'])['bald', 'elf_replace']
    guard()
    listing = execute([cli['executable'], '--list'], producer/'crates/bald', 'cli-list', 120)
    report['cli_list'] = listing
    save()
    assert listing['returncode'] == 0 and not listing['timed_out']
    listed = {line.removesuffix(': test') for line in Path(listing['stdout']).read_text().splitlines() if line.endswith(': test')}
    assert set(methods) <= listed
    guard()
    for method in methods:
        test('cli', 'bald', 'elf_replace', cli, method)
    guard()
    assert len(report['build_batches']) == 3 and len(report['results']) == 12
    report.update(status='passed', source_and_binary_guards_verified_before_after=True, guard_count=guards, full_production_file_count=len(full), finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save()
    print(json.dumps(dict(status='passed', source=source, builds=3, target_invocations=12, report=str(out/'report.json'))), flush=True)
except BaseException as error:
    report.update(status='failed', error=repr(error), traceback=traceback.format_exc(), finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save()
    raise
