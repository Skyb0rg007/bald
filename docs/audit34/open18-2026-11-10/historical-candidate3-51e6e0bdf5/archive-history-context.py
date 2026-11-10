#!/usr/bin/env python3
"""Losslessly archive explicit functional evidence groups; never delete inputs."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile

parser = argparse.ArgumentParser()
parser.add_argument('--groups', required=True)
parser.add_argument('--out', required=True)
parser.add_argument('--source', required=True)
parser.add_argument('--performance-raw', action='store_true',
                    help='Explicit small performance run tree, including generated inputs/outputs/counters.')
args = parser.parse_args()
groups_path = Path(args.groups).resolve()
groups = json.loads(groups_path.read_text())['groups']
out = Path(args.out).resolve()
assert not out.exists(), 'Use a fresh archive namespace.'
out.mkdir(parents=True)
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
extensions = {'.json', '.jsonl', '.log', '.txt', '.md', '.patch', '.py', '.sh',
              '.c', '.cc', '.cpp', '.h', '.s', '.S', '.ld', '.cg', '.warm-callgrind'}
compiled_magics = {b'\x7fELF', b'\x00asm', b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf',
                   b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce'}
manifest = dict(status='preparing', qualified_source_commit=args.source,
                groups_manifest_path=str(groups_path), groups_manifest_sha256=sha(groups_path),
                archiver_sha256=sha(__file__), files=[], links=[], excluded=[], groups=groups,
                originals_deleted=False, performance_raw=args.performance_raw)
protected_cli_hashes = {
    '547a0757de81a9763159a296c4c1c8d759f5d765e19423bd639936651e3e7845',
    '92492afddaff8d5ea2130f132ef048e86e5ab0d74443f3dfd9775a0179626103',
    'b61bf8f09b7114115980ed052d5f7db3bf84d04bba7bb08752f1d3bb27a8f490',
}
seen = set()
for group in groups:
    root = Path(group['path']).absolute()
    assert root.exists() or root.is_symlink(), root
    assert 'sdk' not in group['label'].lower() or root.is_file(), 'SDK trees cannot be groups.'
    label = group['label']
    assert label and all(c.isalnum() or c in '-_.' for c in label)
    entries = sorted(root.rglob('*')) if root.is_dir() and not root.is_symlink() else [root]
    for path in entries:
        key = str(path.absolute())
        if key in seen:
            continue
        seen.add(key)
        info = path.lstat()
        relative = str(path.relative_to(root)) if path != root else path.name
        member = label + '/' + relative
        base = dict(original_path=key, member=member, mode=stat.S_IMODE(info.st_mode))
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            data = os.fsencode(target)
            manifest['links'].append(dict(**base, target=target, size=len(data),
                                          sha256=hashlib.sha256(data).hexdigest()))
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        with path.open('rb') as stream:
            magic = stream.read(8)
        binary = magic[:4] in compiled_magics or magic[:2] == b'MZ' or magic == b'!<arch>\n'
        eligible = (path.suffix in extensions or path.name.endswith('.tar.gz')
                    or path.name.endswith(('.stdout', '.stderr'))
                    or path.name in {'stdout', 'stderr', 'cache'}
                    or path.name.startswith(('cache.', 'cache-')) and 'cache' in label)
        record = dict(**base, size=info.st_size, sha256=sha(path))
        if args.performance_raw:
            assert info.st_size < 16 * 1024 * 1024, ('unexpected large artifact in raw run tree', path)
            assert record['sha256'] not in protected_cli_hashes, ('CLI binaries cannot be archived', path)
            binary = False
            eligible = True
        if binary or not eligible:
            manifest['excluded'].append(dict(**record,
                reason='compiled binary: hash retained, original left in place' if binary
                else 'outside explicit functional-log file allowlist: hash retained'))
        else:
            manifest['files'].append(record)

entries = [('file', r) for r in manifest['files']] + [('link', r) for r in manifest['links']]
entries.sort(key=lambda item: item[1]['member'])
assert len({r['member'] for _, r in entries}) == len(entries)
shards = []
batch = []
charge = 0

def emit_batch():
    global batch, charge
    if not batch:
        return
    name = f'functional-{len(shards):03}.tar.gz'
    archive = out / name
    with archive.open('wb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode='w|', format=tarfile.PAX_FORMAT) as stream:
                for kind, record in batch:
                    member = tarfile.TarInfo(record['member'])
                    member.mode = record['mode']
                    member.uid = member.gid = member.mtime = 0
                    member.uname = member.gname = ''
                    if kind == 'link':
                        assert os.readlink(record['original_path']) == record['target']
                        member.type = tarfile.SYMTYPE
                        member.linkname = record['target']
                        stream.addfile(member)
                    else:
                        source = Path(record['original_path'])
                        assert source.stat().st_size == record['size'] and sha(source) == record['sha256']
                        member.size = record['size']
                        with source.open('rb') as data:
                            stream.addfile(member, data)
                    record['archive'] = name
    assert archive.stat().st_size < 10 * 1024 * 1024, ('oversized shard', name)
    expected = {record['member']: (kind, record) for kind, record in batch}
    actual = set()
    with tarfile.open(archive, 'r:gz') as stream:
        for member in stream:
            assert member.name in expected and member.name not in actual
            actual.add(member.name)
            kind, record = expected[member.name]
            if kind == 'link':
                assert member.issym() and member.linkname == record['target']
            else:
                assert member.isfile() and member.size == record['size']
                data = stream.extractfile(member)
                assert hashlib.file_digest(data, 'sha256').hexdigest() == record['sha256']
    assert actual == set(expected)
    shards.append(dict(path=name, size=archive.stat().st_size, sha256=sha(archive),
                       members=len(batch), all_members_stream_verified=True))
    batch, charge = [], 0

for kind, record in entries:
    cost = (record['size'] if kind == 'file' else 0) + 4096
    if batch and charge + cost > 7 * 1024 * 1024:
        emit_batch()
    batch.append((kind, record))
    charge += cost
emit_batch()
for record in manifest['files']:
    path = Path(record['original_path'])
    assert path.stat().st_size == record['size'] and sha(path) == record['sha256']
for record in manifest['links']:
    assert os.readlink(record['original_path']) == record['target']
manifest.update(status='verified', selected_regular_files=len(manifest['files']),
                selected_links=len(manifest['links']), excluded_files=len(manifest['excluded']),
                raw_regular_bytes=sum(r['size'] for r in manifest['files']), shards=shards,
                compressed_bytes=sum(r['size'] for r in shards), originals_reverified=True)
(out / 'logical-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
(out / 'README.md').write_text(
    '# Verified functional evidence\n\n'
    'Every regular file is stored byte for byte, including original whitespace and line endings. '
    'The logical manifest maps original paths to archive members and pins SHA-256 and sizes. '
    'Symlink target text is preserved without following it. No original evidence was deleted. '
    + ('This explicit small performance tree includes its generated measurement inputs, outputs, '
       'cache data and raw counters; CLI executables and SDK trees are not copied.\n\n'
       if args.performance_raw else
       'Compiled binaries and SDK trees are excluded; their hashes remain in the index where encountered.\n\n')
    + 'Extract each shard into a fresh directory to recover group-relative paths. Use the logical '
    'manifest when restoring an original absolute path. Every shard member was streamed through '
    'decompression and verified, then original inputs were rechecked.\n')
print(json.dumps({key: manifest[key] for key in ['status', 'selected_regular_files', 'selected_links',
    'excluded_files', 'raw_regular_bytes', 'compressed_bytes']}))
