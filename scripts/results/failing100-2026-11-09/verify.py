#!/usr/bin/env python3
"""Run the unchanged selected regression harnesses against an explicit linker."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', type=Path, required=True)
parser.add_argument('--artifacts', type=Path, default=HERE / 'artifacts.json')
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--expect-failure', action='store_true')
parser.add_argument('--jobs', type=int, default=4)
parser.add_argument('--harness-source', type=Path, default=ROOT)
parser.add_argument('--build-harnesses', action='store_true')
args = parser.parse_args()
selection = json.loads((HERE / 'selection.json').read_text())['tests']
assert len(selection) == 100 and len({(r['target'], r['name']) for r in selection}) == 100
binary = args.binary.resolve(strict=True)
env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_PROFILE_TEST_DEBUG='0',
           BALD_REFERENCE_GNU_LD=os.environ.get('BALD_REFERENCE_GNU_LD', '/usr/bin/ld'))
tools = {}
for tool in ['cc', 'as', 'ar', 'clang', 'gcc', 'gcc-ar', 'llvm-mc', 'llvm-readelf',
             'llvm-readobj', 'llvm-objcopy', 'llvm-objdump', 'llvm-ar', 'llvm-nm',
             'llvm-lib', 'readelf', 'nm', env['BALD_REFERENCE_GNU_LD']]:
    probe = subprocess.run([tool, '--version'], env=env, capture_output=True, text=True)
    if probe.returncode:
        raise SystemExit(f'Unavailable regression prerequisite {tool}: {probe.stderr}')
    tools[tool] = (probe.stdout + probe.stderr).splitlines()[0]
if args.build_harnesses or not args.artifacts.exists():
    command = ['cargo', 'test', '--locked', '-p', 'bald', '--no-run', '--message-format=json',
               '--manifest-path', str(args.harness_source / 'Cargo.toml'),
               '--target-dir', str(ROOT / 'target/failing100-harnesses')]
    for target in sorted({r['target'] for r in selection}):
        command += ['--test', target]
    build = subprocess.run(command, env=env, capture_output=True, text=True)
    if build.returncode:
        raise SystemExit(build.stderr)
    artifacts = {}
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if (item.get('reason') == 'compiler-artifact' and item.get('executable')
                and 'test' in item['target']['kind']):
            artifacts[item['target']['name']] = item['executable']
    args.artifacts.write_text(json.dumps(artifacts, indent=2) + '\n')
else:
    artifacts = json.loads(args.artifacts.read_text())
# A single original harness embeds Cargo's linker path at compile time.
# Bind only that exact exec path, preserving argv and every test assertion.
baked = Path(next(iter(artifacts.values()))).parent.parent / 'bald'
binder = ROOT / f'target/failing100-verification/binary-bind-{os.getpid()}.so'
binder.parent.mkdir(parents=True, exist_ok=True)
subprocess.run(['cc', '-shared', '-fPIC', '-O2', str(HERE / 'reference/binary-bind.c'),
                '-ldl', '-o', str(binder)], check=True, env=env)
env.update(CARGO_BIN_EXE_bald=str(binary), LD_PRELOAD=str(binder),
           BALD_TEST_BAKED_BINARY=str(baked))
sha = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
binary_hash = sha(binary)
harness_hashes = {target: sha(path) for target, path in artifacts.items()
                  if target in {r['target'] for r in selection}}

def run(record):
    start = time.monotonic()
    try:
        result = subprocess.run([artifacts[record['target']], '--exact', record['name'], '--nocapture'],
                                cwd=args.harness_source, env=env, capture_output=True,
                                text=True, timeout=180)
        output = result.stdout + result.stderr
        skipped = bool(re.search(r'(?im)^\s*skipp?(?:ing|ed)?\b', output))
        failed = result.returncode != 0 and '1 failed;' in output and not skipped
        passed = result.returncode == 0 and '1 passed;' in output and not skipped
        return dict(record, returncode=result.returncode, passed=passed, failed=failed,
                    skipped=skipped, output=output, seconds=time.monotonic() - start)
    except subprocess.TimeoutExpired as error:
        return dict(record, passed=False, failed=False, timeout=True, output=str(error))

records = []
with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
    for record in executor.map(run, selection):
        records.append(record)
        data = dict(binary=str(binary), binary_sha256=binary_hash,
                    harness_sha256=harness_hashes, tools=tools, records=records)
        temp = args.output.with_suffix('.tmp')
        temp.write_text(json.dumps(data, indent=2) + '\n')
        temp.replace(args.output)
        print(f"{'PASS' if record['passed'] else 'FAIL'} {record['target']}::{record['name']}", flush=True)
if sha(binary) != binary_hash:
    raise SystemExit('Linker changed during verification')
key = 'failed' if args.expect_failure else 'passed'
qualified = sum(record[key] for record in records)
print(f'{qualified}/100 {key}', flush=True)
raise SystemExit(qualified != 100)
