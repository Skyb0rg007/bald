#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay source edits through a Chromium build and relink chrome.dll with Bald.

Diagnostic soak for native Windows PE incremental linking at Chromium scale.
It uses an existing Chromium checkout and build (see windows-perf.md) and its
captured chrome.dll link command. After a full /INCREMENTAL link, every step
edits one function in a source file whose object chrome.dll links directly,
rebuilds that object, and relinks with Bald, recording whether the relink
patched or fell back and why. A file is restored after a few edits, which
patches the removals too, and every edit is undone at the end. The runtime
probe (headless DOM) and the LLDB probe check the patched DLL every few steps.

Run in an initialized Windows shell (scripts/windows-env.ps1).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import random
import re
import subprocess
import time

from script_support import load_script, save_json

replay = load_script('bench-incremental-windows.py', 'incremental_replay')

OUTPUT = 'chrome-bald-check.dll'
# Directories whose objects chrome.dll links directly and that rebuild one
# object per source edit.
ROOTS = ('chrome/browser/', 'components/', 'content/browser/', 'third_party/blink/renderer/core/')


def link_arguments(command: str) -> str:
    arguments = command.split(' ', 1)[1]
    for old, new in [('/OUT:./chrome.dll', f'/OUT:./{OUTPUT}'),
                     ('/IMPLIB:./chrome.dll.lib', f'/IMPLIB:./{OUTPUT}.lib'),
                     ('/PDB:./chrome.dll.pdb', f'/PDB:./{OUTPUT}.pdb')]:
        if arguments.count(old) != 1:
            raise ValueError(f'expected one {old} in the captured command')
        arguments = arguments.replace(old, new)
    # Incremental links keep what /OPT:REF drops and do not fold.
    return arguments + ' /INCREMENTAL /OPT:NOICF /OPT:NOREF'


def candidates(src: Path, build: Path) -> list[tuple[str, str]]:
    """(object, source) pairs: objects in chrome.dll's response file whose
    source is obj/<dir>/<target>/<name>.obj -> <dir>/<name>.cc."""
    out = []
    for token in (build / 'chrome.dll.rsp').read_text(encoding='utf-8', errors='replace').split():
        match = re.fullmatch(r'obj/(.+)/[^/]+/([^/]+)\.obj', token)
        if not match:
            continue
        source = f'{match.group(1)}/{match.group(2)}.cc'
        if source.startswith(ROOTS) and not source.endswith(('_test.cc', '_unittest.cc')) \
                and (src / source).is_file():
            out.append((token, source))
    return out


def read(path: Path) -> str:
    # Bytes as they are: restoring must give back every line ending.
    return path.read_bytes().decode('utf-8', 'surrogateescape')


def write(path: Path, text: str) -> None:
    path.write_bytes(text.encode('utf-8', 'surrogateescape'))


def run(command, cwd: Path, log: Path, timeout=3600) -> int:
    with log.open('ab') as output:
        return subprocess.run(command, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                              timeout=timeout).returncode


def link(bald: Path, arguments: str, build: Path, log: Path) -> tuple[float, str, float | None]:
    start = time.perf_counter()
    done = subprocess.run(f'"{bald}" --stats {arguments}', cwd=build, capture_output=True, text=True,
                          errors='replace', timeout=3600)
    seconds = time.perf_counter() - start
    log.write_text(done.stdout + done.stderr, encoding='utf-8')
    totals = re.findall(r'total ([0-9.]+) ms', done.stderr)
    outcome = replay.outcome(done.stderr) if done.returncode == 0 else f'failed: {done.returncode}'
    return seconds, outcome, float(totals[-1]) / 1000 if totals else None


def probe(repo: Path, script: str, build: Path, results: Path, log: Path) -> bool:
    path = repo / 'scripts/results/windows-2026-09-05' / script
    command = ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
               f"& '{path}' -Arms bald -Build '{build}' -Results '{results}'"]
    return run(command, repo, log, timeout=1800) == 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--src', type=Path, default=Path(r'C:\chromium\src'))
    parser.add_argument('--out', default=r'out\BaldPerf')
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--command', type=Path,
                        default=Path(os.environ.get('USERPROFILE', '.')) / 'bald-results/chromium-link/chrome-link-command.txt')
    parser.add_argument('--repo', type=Path, default=Path(r'C:\src\bald'))
    parser.add_argument('--steps', type=int, default=20)
    parser.add_argument('--seed', type=int, default=1)
    # Chromium's -Wunsafe-buffer-usage-in-libc-call rejects the print edit's
    # fputs.
    parser.add_argument('--kinds', nargs='+', choices=replay.KINDS,
                        default=[kind for kind in replay.KINDS if kind != 'print'])
    parser.add_argument('--edits-per-file', type=int, default=3)
    parser.add_argument('--runtime-every', type=int, default=5)
    parser.add_argument('--debug-every', type=int, default=10)
    parser.add_argument('--evidence', type=Path,
                        default=Path(os.environ.get('USERPROFILE', '.')) / 'bald-results/incremental-chromium')
    args = parser.parse_args()
    build = args.src / args.out
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    directory = args.evidence / f'soak-{stamp}'
    directory.mkdir(parents=True)
    arguments = link_arguments(args.command.read_text(encoding='utf-8').strip())
    rng = random.Random(args.seed)
    pool = candidates(args.src, build)
    print(f'{len(pool)} candidate sources', flush=True)
    report = {'bald': str(args.bald), 'seed': args.seed, 'started_utc': stamp, 'steps': []}
    originals: dict[str, str] = {}
    for stale in build.glob(OUTPUT + '*'):
        stale.unlink()
    try:
        seconds, outcome, internal = link(args.bald, arguments, build, directory / 'link-0.log')
        print(f'step 0: link {seconds:.3f}s {outcome}', flush=True)
        report['steps'].append({'step': 0, 'seconds': seconds, 'internal': internal, 'outcome': outcome})
        current, edits = None, 0
        for step in range(1, args.steps + 1):
            restore = current is not None and edits >= args.edits_per_file
            if current is None or restore:
                if restore:
                    obj, source = current
                    write(args.src / source, originals.pop(source))
                    kind = 'restore'
                    current = None
                if not restore:
                    # A source with a function the edits recognize.
                    while not replay.functions(read(args.src / (current := rng.choice(pool))[1])):
                        pass
                    edits = 0
            if not restore:
                obj, source = current
                path = args.src / source
                text = read(path)
                originals.setdefault(source, text)
                kind = args.kinds[(step - 1) % len(args.kinds)]
                write(path, replay.edit(text, kind, step, rng))
                edits += 1
            compiled = run(['cmd', '/c', 'autoninja', '-C', args.out, obj], args.src, directory / f'compile-{step}.log')
            sample = {'step': step, 'source': source, 'kind': kind, 'compile_exit': compiled}
            if compiled:
                print(f'step {step}: {source} {kind}: compile failed, restoring', flush=True)
                write(args.src / source, originals.pop(source))
                run(['cmd', '/c', 'autoninja', '-C', args.out, obj], args.src, directory / f'compile-{step}-restore.log')
                current = None
            seconds, outcome, internal = link(args.bald, arguments, build, directory / f'link-{step}.log')
            sample.update(seconds=seconds, internal=internal, outcome=outcome)
            checks = []
            if step % args.runtime_every == 0 or step % args.debug_every == 0:
                ok = probe(args.repo, 'chromium-runtime-system-probe.ps1', build, directory, directory / f'runtime-{step}.log')
                checks.append('runtime ' + ('passed' if ok else 'FAILED'))
                if ok and step % args.debug_every == 0:
                    ok = probe(args.repo, 'chromium-debug-probe.ps1', build, directory, directory / f'debug-{step}.log')
                    checks.append('debug ' + ('passed' if ok else 'FAILED'))
            sample['checks'] = checks
            report['steps'].append(sample)
            save_json(directory / 'report.json', report)
            print(f'step {step}: {source} {kind}: link {seconds:.3f}s (bald {internal}) {outcome} {" ".join(checks)}',
                  flush=True)
    finally:
        for source, text in originals.items():
            write(args.src / source, text)
        save_json(directory / 'report.json', report)
    print('REPORT', directory / 'report.json', flush=True)


if __name__ == '__main__':
    main()
