#!/usr/bin/env python3
"""Explicitly restore one losslessly archived obsolete CLI; never execute it."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil

parser = argparse.ArgumentParser()
parser.add_argument('original_path')
args = parser.parse_args()
records = Path(__file__).resolve().parent
receipt = json.loads((records / 'historical-cli-resource-preservation.json').read_text())
row, = [item for item in receipt['binaries'] if item['original_path'] == args.original_path]
sha = lambda p: hashlib.file_digest(Path(p).open('rb'), 'sha256').hexdigest()
archive = Path(row['archive'])
assert sha(archive) == row['archive_sha256']
target = Path(row['original_path'])
assert not target.exists() and not target.is_symlink(), 'Never overwrite a historical/current CLI.'
temporary = target.with_name(target.name + '.restoring-open25')
assert not temporary.exists()
with gzip.open(archive, 'rb') as source, temporary.open('xb') as destination:
    shutil.copyfileobj(source, destination, length=1024 * 1024)
assert temporary.stat().st_size == row['original_bytes'] and sha(temporary) == row['original_sha256']
temporary.chmod(int(row['original_mode'], 8))
os.utime(temporary, ns=(row['original_mtime_ns'], row['original_mtime_ns']))
assert not target.exists() and not target.is_symlink()
os.link(temporary, target)
temporary.unlink()
assert sha(target) == row['original_sha256']
print('Restored exact historical bytes/mode/mtime:', target, '; no execution performed.')
