#!/usr/bin/env python3
"""Losslessly publish one complete or rejected performance attempt: ROOT LABEL."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import shutil
import sys
import tarfile

records = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
label = sys.argv[2]
assert label and all(c.isalnum() or c in '-_.' for c in label)
destination = records / label
destination.mkdir(exist_ok=False)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
files = {}
def add_tree(prefix, directory):
    assert directory.is_dir() and not directory.is_symlink(), directory
    for path in sorted(directory.rglob('*')):
        if path.is_file() or path.is_symlink():
            name = prefix + '/' + str(path.relative_to(directory))
            assert name not in files
            files[name] = path
add_tree('attempt', root)
# Preserve every baseline-wrong preflight, including any rejected/partial one.
for search in [Path('/tmp'), Path('/dev/shm')]:
    for path in sorted(search.glob('open31-integration-cache-fixture-preflight*')):
        if path.is_dir():
            add_tree('baseline-cache-preflights/' + str(search).strip('/').replace('/', '-') + '/' + path.name, path)
manifest = {}
for name, path in files.items():
    if path.is_symlink():
        target = os.readlink(path)
        encoded = os.fsencode(target)
        manifest[name] = dict(kind='symlink', target=target, sha256=hashlib.sha256(encoded).hexdigest(),
                              size=len(encoded), mode=oct(path.lstat().st_mode & 0o777))
    else:
        manifest[name] = dict(kind='file', sha256=sha(path), size=path.stat().st_size,
                              mode=oct(path.stat().st_mode & 0o777))
def unchanged(name):
    path, entry = files[name], manifest[name]
    if entry['kind'] == 'symlink':
        return path.is_symlink() and os.readlink(path) == entry['target']
    return not path.is_symlink() and path.stat().st_size == entry['size'] and sha(path) == entry['sha256']

partitions = []
current = []
size = 0
for name in sorted(files):
    required = manifest[name]['size']
    if current and size + required > 8 * 1024 * 1024:
        partitions.append(current)
        current, size = [], 0
    current.append(name)
    size += required
if current:
    partitions.append(current)
archives = []
verified = set()
for index, names in enumerate(partitions):
    path = destination / f'raw-traces-{index:02d}.tar.gz'
    with tarfile.open(path, 'w:gz', compresslevel=6, dereference=False) as archive:
        for name in names:
            assert unchanged(name)
            archive.add(files[name], arcname=name, recursive=False)
    assert path.stat().st_size < 10 * 1024 * 1024, path
    seen = set()
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            assert member.name in names and member.name not in verified
            entry = manifest[member.name]
            if entry['kind'] == 'symlink':
                assert member.issym() and member.linkname == entry['target'] and member.size == 0
                encoded = os.fsencode(member.linkname)
                assert len(encoded) == entry['size'] and hashlib.sha256(encoded).hexdigest() == entry['sha256']
            else:
                assert member.isfile()
                stream = archive.extractfile(member)
                assert hashlib.file_digest(stream, 'sha256').hexdigest() == entry['sha256']
                assert member.size == entry['size']
            seen.add(member.name)
            verified.add(member.name)
    assert seen == set(names)
    archives.append(dict(archive=path.name, sha256=sha(path), bytes=path.stat().st_size, members=names))
assert verified == set(files)
assert all(unchanged(name) for name in files)
(records / label / 'raw-manifest.json').write_text(json.dumps(dict(
    source_root=str(root), recorded_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), files=manifest), indent=2) + '\n')
archive_report = dict(status='passed', archives=archives, member_count=len(files),
                      uncompressed_bytes=sum(entry['size'] for entry in manifest.values() if entry['kind'] == 'file'),
                      symlink_count=sum(entry['kind'] == 'symlink' for entry in manifest.values()),
                      compressed_bytes=sum(entry['bytes'] for entry in archives),
                      every_member_decompressed_sha256_and_size_verified=True,
                      originals_rechecked_and_retained=True,
                      callgrind_trace_count=sum(name.endswith('.cg') for name in files),
                      boundary='Raw bytes retained, including rejected/partial attempts and all baseline-cache preflights. Symlink targets are preserved/verified as link metadata without dereferencing any target binary. No raw file was deleted or rewritten. Extract archives into a fresh directory to reconstruct named members.')
(destination / 'raw-archive.json').write_text(json.dumps(archive_report, indent=2) + '\n')
for name in ['pipeline.json', 'performance-results.json', 'candidate-build-receipt.json',
             'baseline-build-receipt.json', 'performance-plan.json', 'debug-qualification.json',
             'optimized-qualification.json', 'final-source-guard.json']:
    if (root / name).is_file():
        shutil.copy2(root / name, destination / name)
for name, path in [('main38.json', 'main38/report.json'), ('longname.json', 'longname/report.json'),
                   ('cpp.json', 'cpp/report.json'), ('lto512.json', 'lto512/report.json'),
                   ('loong.json', 'loong/report.json'), ('cache-upgrade.json', 'cache-upgrade/report.json')]:
    if (root / path).is_file():
        shutil.copy2(root / path, destination / name)
summary = archive_report | dict(status='verified archive', destination=str(destination))
print(json.dumps(summary | {'archives': len(archives)}, sort_keys=True))
