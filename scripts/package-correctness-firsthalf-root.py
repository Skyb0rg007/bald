#!/usr/bin/env python3
"""Preserve source-bound root checks and losslessly segmented first-half counters."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--phase', required=True)
p.add_argument('--raw', type=Path, required=True)
p.add_argument('--evidence', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--integration-status', required=True)
p.add_argument('--allow-partial', action='store_true')
a = p.parse_args()
assert not a.output.exists(), 'preserve previous evidence'
a.output.mkdir(parents=True)
manifest = json.loads((a.evidence / (a.phase + '-artifacts.json')).read_text())
source = manifest['source_commit']
shutil.copy2(a.evidence / (a.phase + '-artifacts.json'), a.output)
(a.output / 'harnesses').mkdir()
hashes = {}
for name in ['scripts/bench-correctness-firsthalf-root.py', 'scripts/test-correctness-firsthalf-root.py',
             'scripts/correctness_completion_support.py', 'scripts/correctness_elf_support.py',
             'scripts/reference_lld.py', 'scripts/script_support.py', 'scripts/bench_env.py',
             'Cargo.lock', 'rust-toolchain.toml']:
    data = subprocess.check_output(['git', 'show', source + ':' + name])
    target = a.output / 'harnesses' / (Path(name).name + '.gz')
    target.write_bytes(gzip.compress(data, mtime=0))
    hashes[name] = hashlib.sha256(data).hexdigest()
(a.output / 'harnesses.json').write_text(json.dumps(hashes, indent=2) + '\n')
report = json.loads((a.raw / 'report.json').read_text())
assert (a.allow_partial or len(report['rows']) == 36)
assert all(len(r['instructions']['candidate']) == 3 for r in report['rows'])
assert report['harness_sha256'] == hashes['scripts/bench-correctness-firsthalf-root.py']
shutil.copy2(a.raw / 'report.json', a.output / 'performance.json')
logs = list(Path('/tmp').glob('bald-firsthalf-root-' + a.phase + '-*'))
logs += list(Path('/tmp').glob('bald-firsthalf-' + a.phase + '-*'))
for path in logs:
    if path.is_file() and path.suffix in ['.log', '.json', '.jsonl']:
        (a.output / (path.name + '.gz')).write_bytes(gzip.compress(path.read_bytes(), mtime=0))
archive = a.output / 'performance-raw.tar.gz'
with tarfile.open(archive, 'w:gz') as stream:
    stream.add(a.raw, arcname=a.raw.name)
size = archive.stat().st_size
archive_sha = hashlib.file_digest(archive.open('rb'), 'sha256').hexdigest()
if size > 8 * 1024 * 1024:
    parts = []
    with archive.open('rb') as stream:
        while data := stream.read(8 * 1024 * 1024):
            target = a.output / (archive.name + f'.part{len(parts)+1:02d}')
            target.write_bytes(data)
            parts.append({'path': target.name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    descriptor = archive.with_name(archive.name + '.parts.json')
    descriptor.write_text(json.dumps({'archive': archive.name, 'bytes': size, 'sha256': archive_sha,
                                     'parts': parts}, indent=2) + '\n')
    archive.unlink()
    raw_reference = descriptor.name
else:
    raw_reference = archive.name
summary = {'source_commit': source, 'integration_status': a.integration_status,
           'component_status': ('interrupted' if len(report['rows']) != 36 else
                                'passed' if all(r['pass'] for r in report['rows']) else 'failed'),
           'counter': report['counter'], 'cells': len(report['rows']),
           'maximum_instruction_ratio': max(r['instruction_ratio'] for r in report['rows']),
           'raw': raw_reference, 'raw_archive_sha256': archive_sha,
           'note': 'Counter results alone do not qualify another component; see global qualification.'}
(a.output / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
