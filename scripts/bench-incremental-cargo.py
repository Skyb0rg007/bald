#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay source edits through a cargo project's debug build, linking with
Bald's incremental PE linker, and check each result.

Diagnostic soak test for native Windows. Every step edits one function in
a Rust source file, runs `cargo build`, and reads Bald's --stats output to
see whether the link patched, null-linked or fell back, and why. Each
result runs `--version` and a fixed search whose output must match the
first build's; every --deep-every steps the whole PDB is read back with
llvm-pdbutil and lldb must stop in `main` at its source line.
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

FUNCTION = re.compile(r'^\s*(pub(\([a-z]+\))? )?fn [a-z_][a-z0-9_]*(<[^>]*>)?\(.*\{\s*$')
KINDS = ['lines', 'body', 'print', 'helper']


def functions(text: str) -> list[int]:
    lines = text.split('\n')
    return [i for i, line in enumerate(lines)
            if FUNCTION.match(line) and 'const fn' not in line and not line.lstrip().startswith('//')]


def edit(text: str, kind: str, step: int, rng: random.Random) -> str | None:
    found = functions(text)
    if not found:
        return None
    lines = text.split('\n')
    at = rng.choice(found) + 1
    tag = f'BALD_REPLAY_{step}'
    if kind == 'lines':
        lines.insert(at, f'    // {tag}: a comment that moves every later line')
    elif kind == 'body':
        lines.insert(at, f'    {{ let v = std::hint::black_box({step}u64); let _ = v; }}')
    elif kind == 'print':
        lines.insert(at, f'    if std::env::var_os("{tag}").is_some() {{ eprintln!("{tag}"); }}')
    else:
        # A function of its own, defined in the body so it resolves in impls.
        lines.insert(at, f'    {{ #[inline(never)] fn bald_replay_helper_{step}(x: u64) -> u64 {{ x * {step} + 1 }} '
                         f'let r = bald_replay_helper_{step}(std::hint::black_box({step})); let _ = r; }}')
    return '\n'.join(lines)


def outcome(text: str) -> str:
    if 'null-link' in text:
        return 'null'
    if 'patch-link' in text:
        return 'patched'
    reasons = re.findall(r'fell back to full link: (.*)', text)
    return 'full: ' + ' / '.join(reasons) if reasons else 'full'


def link_seconds(text: str) -> float | None:
    totals = re.findall(r'\(total ([\d.]+) ms\)', text)
    return float(totals[-1]) / 1000 if totals else None


def deep_check(exe: Path, llvm: Path, project: Path, directory: Path) -> str | None:
    pdb = exe.with_suffix('.pdb')
    for flags in (['-summary', '-modules', '-section-contribs', '-globals', '-publics'],
                  ['-types', '-ids'], ['-symbols']):
        done = subprocess.run([str(llvm / 'bin/llvm-pdbutil.exe'), 'dump', *flags, str(pdb)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=900)
        if done.returncode or 'error' in done.stderr.lower():
            return f'llvm-pdbutil dump {" ".join(flags)}: {done.returncode} {done.stderr[-300:]}'
    python = subprocess.run(['uv', 'python', 'find', '--managed-python', '3.11'], capture_output=True, text=True).stdout.strip()
    env = dict(os.environ)
    if python:
        env['PYTHONHOME'] = str(Path(python).parent)
        env['PATH'] = str(Path(python).parent) + os.pathsep + env['PATH']
    debug = subprocess.run([str(llvm / 'bin/lldb.exe'), '--batch', '-o', 'b rg::main', '-o', 'run',
                            '-o', 'source info', '--', str(exe), '--version'],
                           capture_output=True, text=True, timeout=900, env=env, cwd=directory)
    found = re.search(r'main\.rs:(\d+)', debug.stdout)
    if 'stop reason = breakpoint' not in debug.stdout or not found:
        return 'lldb did not stop in main.rs: ' + debug.stdout[-400:]
    line = int(found.group(1))
    text = (project / 'crates/core/main.rs').read_text(encoding='utf-8').split('\n')
    if not any('fn main' in text[i] for i in range(max(0, line - 6), min(len(text), line + 1))):
        return f'lldb stopped at main.rs:{line}, which is not at fn main'
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path(r'C:\bald-workloads\ripgrep'))
    parser.add_argument('--binary', default='rg')
    parser.add_argument('--bald', type=Path, required=True)
    parser.add_argument('--llvm', type=Path, default=Path(r'C:\bald-tools\llvm-22.1.8'))
    parser.add_argument('--steps', type=int, default=12)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--deep-every', type=int, default=0)
    parser.add_argument('--evidence', type=Path,
                        default=Path(os.environ.get('USERPROFILE', '.')) / 'bald-results/incremental')
    args = parser.parse_args()
    project = args.project.resolve()
    directory = args.evidence / datetime.now(timezone.utc).strftime('cargo-%Y%m%d-%H%M%S')
    directory.mkdir(parents=True)
    logs = directory / 'links'
    logs.mkdir()
    # The linker: Bald with --stats, each link's stderr in a file of its own
    # (cargo links build scripts in parallel).
    script = directory / 'bald-link.py'
    script.write_text(
        'import subprocess, sys, uuid\n'
        f'done = subprocess.run([{str(args.bald)!r}, "--stats", *sys.argv[1:]], stderr=subprocess.PIPE)\n'
        'words = []\n'
        'for a in sys.argv[1:]:\n'
        '    words += open(a[1:], encoding="utf-16" if open(a[1:], "rb").read(2) == b"\\xff\\xfe" '
        'else "utf-8", errors="replace").read().split("\\n") if a.startswith("@") else [a]\n'
        f'with open({str(logs)!r} + "/link-" + uuid.uuid4().hex + ".log", "wb") as log:\n'
        '    log.write(("ARGS " + "\\x1f".join(words) + "\\n").encode())\n'
        '    log.write(done.stderr)\n'
        'sys.stderr.buffer.write(done.stderr)\n'
        'sys.exit(done.returncode)\n')
    wrapper = directory / 'bald-link.cmd'
    wrapper.write_text(f'@"{sys.executable}" "{script}" %*\r\n')
    env = dict(os.environ)
    env['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'] = str(wrapper)
    env['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS'] = \
        '-C target-feature=+crt-static -C link-arg=/INCREMENTAL'
    subprocess.run(['git', '-C', str(project), 'checkout', '--', '.'], check=True)
    sources = sorted(p for p in (project / 'crates').rglob('*.rs')
                     if 'tests' not in p.parts and functions(p.read_text(encoding='utf-8')))
    rng = random.Random(args.seed)
    exe = project / 'target/debug' / f'{args.binary}.exe'
    # Search a snapshot of the sources as they were: the edits change them.
    corpus = directory / 'corpus'
    import shutil
    shutil.copytree(project / 'crates/searcher', corpus)
    search = [str(exe), '--count-matches', '--sort', 'path', 'fn ', str(corpus)]
    report = {'steps': []}
    expected = None
    previous_args = None
    for step in range(args.steps + 1):
        record = {'step': step}
        if step:
            for _ in range(20):
                source = rng.choice(sources)
                text = source.read_text(encoding='utf-8')
                edited = edit(text, KINDS[(step - 1) % len(KINDS)], step, rng)
                if edited:
                    source.write_text(edited, encoding='utf-8', newline='')
                    record['edit'] = str(source.relative_to(project))
                    break
        seen = set(logs.iterdir())
        started = time.perf_counter()
        build = subprocess.run(['cargo', 'build', '--bin', args.binary], cwd=project, env=env,
                               capture_output=True, text=True)
        record['build_seconds'] = time.perf_counter() - started
        # The binary links last.
        new = sorted(set(logs.iterdir()) - seen, key=lambda p: p.stat().st_mtime)
        linked = new[-1].read_text(errors='replace') if new else ''
        record['outcome'] = outcome(linked) if linked else 'no link'
        words = re.search(r'^ARGS (.*)$', linked, re.M)
        words = words.group(1).split('\x1f') if words else None
        if 'command line changed' in record['outcome'] and previous_args and words:
            record['changed_args'] = [w for w in words if w not in previous_args][:5] + \
                ['-' + w for w in previous_args if w not in words][:5]
        if words:
            previous_args = words
        record['link_seconds'] = link_seconds(linked)
        failure = None
        if build.returncode:
            failure = 'build failed: ' + build.stderr[-600:]
        else:
            version = subprocess.run([str(exe), '--version'], capture_output=True, text=True)
            found = subprocess.run(search, capture_output=True, text=True)
            if version.returncode:
                failure = '--version failed'
            elif expected is None:
                expected = found.stdout
            elif found.stdout != expected:
                failure = 'search output differs from the first build'
            if not failure and args.deep_every and step % args.deep_every == 0:
                failure = deep_check(exe, args.llvm, project, directory)
                record['deep_checked'] = True
        if failure:
            record['validation_failure'] = failure
        sizes = {name: path.stat().st_size for name, path in
                 [('image', exe), ('pdb', exe.with_suffix('.pdb'))] if path.exists()}
        record['sizes'] = sizes
        report['steps'].append(record)
        (directory / 'report.json').write_text(json.dumps(report, indent=1))
        link = f'{record["link_seconds"]:.3f}s' if record['link_seconds'] else '-'
        print(f'step {step}: link {link} {record["outcome"]} {failure or ""}'
              f'{" args " + str(record["changed_args"]) if "changed_args" in record else ""}'
              f'{" deep-checked" if record.get("deep_checked") else ""} sizes {sizes}', flush=True)
    subprocess.run(['git', '-C', str(project), 'checkout', '--', '.'], check=True)
    print('REPORT', directory / 'report.json', flush=True)


if __name__ == '__main__':
    sys.exit(main())
