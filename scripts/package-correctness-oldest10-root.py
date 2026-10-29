#!/usr/bin/env python3
"""Retain complete root qualification attempts, including rejected producers."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import tarfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--label', required=True)
    parser.add_argument('--initial-only', action='store_true')
    args = parser.parse_args()
    destination = Path(__file__).resolve().parent / 'results/correctness-oldest10-2026-10-29/root' / args.label
    assert not destination.exists(), 'preserve earlier attempts'
    destination.mkdir(parents=True)
    if args.initial_only:
        sources = [path for path in Path('/tmp').glob('bald-oldest10-root-*')
                   if not path.name.startswith(('bald-oldest10-root-shipping2', 'bald-oldest10-root-shipping3',
                                                'bald-oldest10-root-shipping4'))]
    else:
        source = Path('/tmp/bald-oldest10-root-' + args.label)
        report = json.loads((source / 'summary.json').read_text())
        assert report['status'] in ['passed', 'failed']
        sources = [source]
    members = {}
    with tarfile.open(destination / 'raw.tar.gz', 'w:gz') as archive:
        for source in sorted(sources):
            paths = sorted(source.rglob('*')) if source.is_dir() else [source]
            for path in paths:
                if path.is_file() and not path.is_symlink():
                    name = str(path.relative_to(source)) if source.is_dir() and not args.initial_only else str(path.relative_to('/tmp'))
                    archive.add(path, arcname=name)
                    members[name] = digest(path)
                    if not args.initial_only and path.name in ['report.json', 'summary.json']:
                        target = destination / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(path, target)
    scripts = Path(__file__).resolve().parent
    for name in ['test-correctness-oldest10-root.py', 'bench-correctness-oldest10-root.py',
                 'qualify-correctness-oldest10-root.py', Path(__file__).name]:
        (destination / (name + '.gz')).write_bytes(gzip.compress((scripts / name).read_bytes(), mtime=0))
    (destination / 'archive.json').write_text(json.dumps({
        'sources': list(map(str, sources)), 'archive_sha256': digest(destination / 'raw.tar.gz'),
        'members': members}, indent=2) + '\n')
    print('Packaged', destination)


if __name__ == '__main__':
    main()
