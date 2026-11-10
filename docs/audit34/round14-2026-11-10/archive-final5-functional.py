#!/usr/bin/env python3
"""Archive the accepted published-checkpoint functional packet after counters pass."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

records = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--debug-root', type=Path, default=Path('/tmp/round14-qualified-final5-debug'))
parser.add_argument('--optimized-root', type=Path, default=Path('/tmp/round14-qualified-final5-optimized'))
parser.add_argument('--stage', type=Path, default=Path('/tmp/round14-final5-functional-metadata'))
parser.add_argument('--label-prefix', default='functional-final5')
args = parser.parse_args()
assert args.label_prefix and all(c.isalnum() or c in '-_.' for c in args.label_prefix)
checkpoint = 'eb667045e93d67c5d86cb79a679f0593355e519a'
expected_sha = {
    'debug': '8c23d014e84b2833433838fcaedfbd0f85a0d714b85be45a2b7894e82fe2fa97',
    'optimized': '0eff363c94f86d319578b0c4a660762c94b2d9f0a12657f149bd471a9cd63055',
}
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
# These inexpensive receipt checks intentionally precede directory traversal,
# archive creation and any copying of metadata logs.
performance = json.loads((records / 'performance-results.json').read_text())
candidate = json.loads((records / 'candidate-build-receipt.json').read_text())
assert performance['status'] == 'accepted' and performance['workload_count'] == 43
assert performance['qualified_source_commit'] == candidate['qualified_source_commit'] == checkpoint
assert performance['byte_identical_workloads'] == 43 and performance['all_correctness_oracles_passed']
assert performance['binary_sha256']['candidate'] == expected_sha['optimized']
assert candidate['candidate_binary_sha256'] == expected_sha['optimized']
roots = {'debug': args.debug_root.resolve(strict=True), 'optimized': args.optimized_root.resolve(strict=True)}
qualifications = {}
external_roots = {}
external_receipts = {}
for profile, root in roots.items():
    gate = json.loads((root / 'qualification.json').read_text())
    assert gate['status'] == 'passed' and gate['profile'] == profile and gate['tag'] == 'final5'
    assert gate['binary_sha256'] == expected_sha[profile]
    assert gate['primary_passed'] == 13 and gate['preservation_passed'] == 315 and gate['no_skips']
    assert gate['upstream_merge_regressions_passed'] == 22 and gate['latest_upstream_followup_passed'] == 5
    assert gate['upstream_optional_sdk_blocked_methods'] == 8
    assert all(job['returncode'] == 0 for job in gate['jobs'])
    qualifications[profile] = gate
    for kind, filename, work_key in [
        ('loong-weak', 'loong-weak-final5-' + profile + '.json', 'work'),
        ('loong-marker', 'loong-marker-preservation-final5-' + profile + '.json', 'workdir'),
    ]:
        receipt_path = records / filename
        receipt = json.loads(receipt_path.read_text())
        if kind == 'loong-weak':
            assert receipt['status'] == 'passed' and receipt['candidate_sha256'] == expected_sha[profile]
            assert receipt['candidate_sha_stable']
        else:
            assert receipt['candidate']['sha256_before'] == receipt['candidate']['sha256_after'] == expected_sha[profile]
            assert receipt['all_expected_outcomes_match'] and receipt['all_candidate_runs_pass']
        work = Path(receipt[work_key]).resolve(strict=True)
        assert work.is_dir() and work.is_relative_to(Path('/tmp')) and work != Path('/tmp')
        role = kind + '-' + profile
        external_roots[role] = work
        external_receipts[role] = dict(path=filename, sha256=sha(receipt_path), binary_sha256=expected_sha[profile])

package_log = Path('/tmp/round14-final5-package-tests.log')
package_text = package_log.read_text()
assert 'test result: FAILED' not in package_text
counts = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', package_text)
package_count = sum(int(row[0]) for row in counts)
assert package_count >= 194 and all(row[1:] == ('0', '0') for row in counts)
labels = {profile: args.label_prefix + '-' + profile for profile in roots}
labels.update({role: args.label_prefix + '-' + role for role in external_roots})
labels['metadata'] = args.label_prefix + '-metadata'
assert all(not (records / label).exists() for label in labels.values())
stage = args.stage.resolve()
stage.mkdir(parents=True, exist_ok=False)
copied = {}

def copy_metadata(source, relative, required=True):
    source = Path(source)
    if not source.exists():
        assert not required, source
        return
    assert source.is_file() and not source.is_symlink()
    assert source.suffix in {'.json', '.jsonl', '.log'}
    assert source.stat().st_size < 32 * 1024 * 1024, source
    digest = sha(source)
    destination = stage / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    assert sha(destination) == sha(source) == digest
    copied[relative] = dict(original=str(source), sha256=digest, bytes=source.stat().st_size)

for name in ['candidate-build-receipt.json', 'baseline-build-receipt.json',
             'baseline-build-inputs-extension.json', 'performance-plan.json',
             'performance-results.json', 'final5-debug-build-receipt.json',
             'final5-source-checks.json', 'final5-generated-ci-duplicates.json',
             'scope.json', 'upstream-required-preservation-plan.json',
             'latest-upstream-followup-plan.json']:
    copy_metadata(records / name, 'records/' + name)
copy_metadata(records / 'sh4-sdk-runtime-blocker/sdk-receipt.json', 'records/sh4-sdk-runtime-blocker/sdk-receipt.json')
for profile in roots:
    for filename in ['loong-weak-final5-' + profile + '.json',
                     'loong-marker-preservation-final5-' + profile + '.json',
                     'loong-final5-' + profile + '-summary.json']:
        copy_metadata(records / filename, 'records/' + filename)
    for suffix in ['gd', 'ie', 'summary']:
        filename = 'tls-arm-binding/qualified-final5-' + profile + '-' + suffix + '.json'
        copy_metadata(records / filename, 'records/' + filename)
for name in ['round14-final5-debug-build.jsonl', 'round14-final5-debug-build.log',
             'round14-optimized-candidate-final5-build.log', 'round14-final5-package-tests.log',
             'round14-final5-artifacts.json']:
    copy_metadata(Path('/tmp') / name, 'logs/' + name)
copy_metadata(Path('/tmp/round14-cache-upgrade-final5/report.json'), 'records/cache-upgrade-final5.json')
(stage / 'collection.json').write_text(json.dumps(dict(
    published_checkpoint=checkpoint, metadata_files=copied, package_tests_passed=package_count,
    qualifier_roots={profile: str(root) for profile, root in roots.items()},
    cli_identity=expected_sha, cli_targets_dereferenced_or_copied=False,
    sdk_binaries_included=False, original_files_retained=True,
), indent=2) + '\n')

helper = records / 'archive-performance-attempt.py'
helper_sha = sha(helper)
entries = []
for role, root in [*roots.items(), *external_roots.items(), ('metadata', stage)]:
    label = labels[role]
    command = [sys.executable, str(records / 'bounded-run.py'), 'timeout',
               '--signal=TERM', '--kill-after=10s', '1800s',
               sys.executable, str(helper), str(root), label]
    log = stage / ('archive-' + role + '.log') if role != 'metadata' else stage.parent / (stage.name + '-archive.log')
    with log.open('wb') as output:
        result = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT)
    assert result.returncode == 0, (role, result.returncode, str(log))
    directory = records / label
    report_path, manifest_path = directory / 'raw-archive.json', directory / 'raw-manifest.json'
    report, manifest = json.loads(report_path.read_text()), json.loads(manifest_path.read_text())
    assert report['status'] == 'passed' and report['every_member_decompressed_sha256_and_size_verified']
    assert report['originals_rechecked_and_retained'] and manifest['source_root'] == str(root)
    shards = []
    for item in report['archives']:
        path = directory / item['archive']
        assert path.stat().st_size == item['bytes'] < 10 * 1024 * 1024 and sha(path) == item['sha256']
        shards.append(dict(path=str(path.relative_to(records)), sha256=item['sha256'], bytes=item['bytes']))
    entry = dict(source_root=str(root), classification='accepted-final5-' + role,
                 published_checkpoint=checkpoint, archive_directory=label,
                 raw_manifest_sha256=sha(manifest_path), verification_receipt_sha256=sha(report_path),
                 archive_shards=shards, member_count=report['member_count'], symlink_count=report['symlink_count'],
                 uncompressed_file_bytes=report['uncompressed_bytes'], compressed_bytes=report['compressed_bytes'],
                 raw_originals_retained=True, every_member_decompressed_sha256_and_size_verified=True)
    if role in qualifications:
        gate = qualifications[role]
        entry['qualification'] = {key: gate[key] for key in ['status', 'profile', 'binary', 'binary_sha256',
                                'primary_passed', 'preservation_passed', 'upstream_merge_regressions_passed',
                                'latest_upstream_followup_passed', 'upstream_optional_sdk_blocked_methods']}
    elif role == 'metadata':
        entry.update(package_tests_passed=package_count, metadata_manifest='collection.json',
                     original_package_log=str(package_log), original_package_log_sha256=sha(package_log))
    else:
        entry['qualification_receipt'] = external_receipts[role]
    entries.append(entry)
assert sha(helper) == helper_sha
assert all(sha(item['original']) == item['sha256'] for item in copied.values())

index_path = records / 'evidence-index.json'
index = json.loads(index_path.read_text()) if index_path.exists() else dict(status='verified', entries=[], notes=[])
assert not {entry['archive_directory'] for entry in entries} & {entry['archive_directory'] for entry in index['entries']}
history = records / 'evidence-index-history'
history.mkdir(exist_ok=True)
if index_path.exists():
    backup = history / ('before-' + args.label_prefix + '.json')
    assert not backup.exists()
    shutil.copy2(index_path, backup)
    index['previous_index'] = dict(path=str(backup.relative_to(records)), sha256=sha(backup))
index['entries'].extend(entries)
index.update(status='verified', updated_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
             published_checkpoint=checkpoint, latest_archive_helper_sha256=helper_sha)
index['notes'].append('Final5 published-checkpoint functional roots and source/package/build metadata archived serially after accepted43 counters; original files and historical index retained. CLI links are preserved as metadata and no SDK binaries were staged.')
index_path.write_text(json.dumps(index, indent=2) + '\n')
print(json.dumps(dict(status='verified', published_checkpoint=checkpoint, entries=entries, evidence_index=str(index_path)), indent=2))
