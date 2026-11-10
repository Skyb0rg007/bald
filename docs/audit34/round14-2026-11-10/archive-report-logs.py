#!/usr/bin/env python3
"""Losslessly compact loose report logs after all writers finish."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import shutil
import tarfile

records = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--label', default='remaining-raw-logs')
args = parser.parse_args()
assert args.label and all(c.isalnum() or c in '-_.' for c in args.label)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
paths = sorted(records.rglob('*.log'))
assert paths and all(path.is_file() and not path.is_symlink() for path in paths)
manifest = {str(path.relative_to(records)): dict(sha256=sha(path), bytes=path.stat().st_size,
            mode=oct(path.stat().st_mode & 0o777)) for path in paths}
destination = records / args.label
destination.mkdir(exist_ok=False)
partitions, current, size = [], [], 0
for name in sorted(manifest):
    required = manifest[name]['bytes']
    if current and size + required > 8 * 1024 * 1024:
        partitions.append(current)
        current, size = [], 0
    current.append(name)
    size += required
if current:
    partitions.append(current)

archives, verified = [], set()
for index, names in enumerate(partitions):
    archive_path = destination / ('raw-logs-' + str(index).zfill(2) + '.tar.gz')
    with tarfile.open(archive_path, 'w:gz', compresslevel=6, dereference=False) as archive:
        for name in names:
            source = records / name
            assert not source.is_symlink() and sha(source) == manifest[name]['sha256']
            archive.add(source, arcname=name, recursive=False)
    assert archive_path.stat().st_size < 10 * 1024 * 1024
    seen = set()
    with tarfile.open(archive_path, 'r:gz') as archive:
        for member in archive:
            assert member.isfile() and member.name in names and member.name not in verified
            entry = manifest[member.name]
            assert member.size == entry['bytes']
            assert hashlib.file_digest(archive.extractfile(member), 'sha256').hexdigest() == entry['sha256']
            seen.add(member.name)
            verified.add(member.name)
    assert seen == set(names)
    archives.append(dict(path=archive_path.name, sha256=sha(archive_path),
                         bytes=archive_path.stat().st_size, members=names))
assert verified == set(manifest)
assert all(not path.is_symlink() and path.stat().st_size == manifest[str(path.relative_to(records))]['bytes']
           and sha(path) == manifest[str(path.relative_to(records))]['sha256'] for path in paths)

manifest_path = destination / 'logical-path-manifest.json'
manifest_path.write_text(json.dumps(dict(report_root=str(records), files=manifest), indent=2) + '\n')
receipt_path = destination / 'verification.json'
receipt = dict(status='verified-before-report-copy-removal',
               recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
               log_count=len(manifest), uncompressed_bytes=sum(entry['bytes'] for entry in manifest.values()),
               compressed_bytes=sum(entry['bytes'] for entry in archives), archive_shards=archives,
               logical_manifest_sha256=sha(manifest_path),
               every_member_decompressed_sha256_and_size_verified=True,
               original_report_bytes_rechecked=True, tmp_originals_touched=False,
               existing_archives_modified=False, frozen_helpers_or_metadata_modified=False,
               recovery='Extract each raw-logs-*.tar.gz into the report root to restore identical original relative paths.')
receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
# Verify the durable receipts themselves before removing a single loose copy.
assert json.loads(manifest_path.read_text())['files'] == manifest
assert json.loads(receipt_path.read_text())['logical_manifest_sha256'] == sha(manifest_path)
assert all(sha(destination / item['path']) == item['sha256'] for item in archives)
for path in paths:
    name = str(path.relative_to(records))
    assert not path.is_symlink() and path.stat().st_size == manifest[name]['bytes'] and sha(path) == manifest[name]['sha256']
    path.unlink()
receipt.update(status='passed', plaintext_report_copies_removed=len(paths),
               report_copy_removal_complete=True)
receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
(destination / 'README.md').write_text('''# Raw report logs

These shards preserve the remaining loose command logs byte for byte, including original whitespace. Every member was decompressed and its SHA-256 and size verified before any plaintext report copy was removed. `logical-path-manifest.json` records each original path relative to the report root. Extract every `raw-logs-*.tar.gz` into that root to restore identical files at their original paths. Historical JSON records and hashes are unchanged; their referenced log paths can be restored this way. Original `/tmp` logs and all earlier archives remain untouched. Earlier separately archived log groups remain in their original archive directories.
''')

index_path = records / 'evidence-index.json'
index = json.loads(index_path.read_text())
history = records / 'evidence-index-history'
history.mkdir(exist_ok=True)
backup = history / ('before-' + args.label + '.json')
assert not backup.exists()
shutil.copy2(index_path, backup)
index['previous_index'] = dict(path=str(backup.relative_to(records)), sha256=sha(backup))
index['report_log_compaction'] = dict(directory=args.label, log_count=len(paths),
    logical_path_manifest=str(manifest_path.relative_to(records)), logical_manifest_sha256=sha(manifest_path),
    verification_receipt=str(receipt_path.relative_to(records)), verification_receipt_sha256=sha(receipt_path),
    archives=[dict(path=str((destination / item['path']).relative_to(records)), sha256=item['sha256'], bytes=item['bytes']) for item in archives],
    plaintext_report_copies_removed=True, tmp_originals_untouched=True,
    restored_paths_identical=True)
index['updated_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
index['notes'].append('Loose report command logs were losslessly compacted only after archive/member/receipt verification; extract the remaining-raw-logs shards into this report root to restore original logical paths. Historical JSON and old archives were not rewritten.')
index_path.write_text(json.dumps(index, indent=2) + '\n')
print(json.dumps(dict(status='passed', log_count=len(paths), archive_shards=len(archives),
                     compressed_bytes=receipt['compressed_bytes'], uncompressed_bytes=receipt['uncompressed_bytes'],
                     receipt=str(receipt_path), manifest=str(manifest_path)), indent=2))
