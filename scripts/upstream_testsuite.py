"""Shared mechanics for the upstream differential suites."""

import collections
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def identity(binary):
    with Path(binary).open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(binary), "sha256": digest}


def run(command, cwd, log, *, env=None, timeout=1800):
    """Keep the full output, and terminate descendants when a test hangs."""
    with Path(log).open("w") as output:
        child = subprocess.Popen([str(arg) for arg in command], cwd=cwd,
                                 stdout=output, stderr=subprocess.STDOUT,
                                 env=env, start_new_session=os.name != "nt")
        try:
            return child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if child.poll() is None:
                    child.kill()
            else:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            output.write(f"\nHARNESS TIMEOUT after {timeout}s\n")
            return 124


def checkout(work, repository, revision, supplied=None):
    source = supplied.resolve() if supplied else work / "source"
    if not source.exists() and re.fullmatch(r"[0-9a-f]{40}", revision):
        subprocess.run(["git", "init", "--quiet", str(source)], check=True)
        subprocess.run(["git", "fetch", "--quiet", "--depth", "1", repository, revision], cwd=source, check=True)
        subprocess.run(["git", "checkout", "--quiet", "--detach", revision], cwd=source, check=True)
    elif not source.exists():
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", "--branch", revision,
                        repository, str(source)], check=True)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source,
                                     text=True).strip()
    pinned = subprocess.check_output(["git", "rev-parse", f"{revision}^{{commit}}"],
                                     cwd=source, text=True).strip()
    if actual != pinned:
        raise SystemExit(f"{source} is at {actual}, expected {revision} ({pinned})")
    # A changed fixture or Makefile invalidates the differential comparison.
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"],
                               cwd=source, text=True).strip():
        raise SystemExit(f"{source} has modified tracked files; use a clean upstream checkout")
    return source, actual


def snapshot(binary, destination):
    binary = Path(binary).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"executable missing: {binary}")
    shutil.copy2(binary, destination)
    return destination


def linker_shim(directory, linker, trace, driver="ld"):
    """Trace before exec, including failed links and negative-test invocations."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "invoke.py"
    script.write_text(
        "import json, os, sys\n"
        f"fd = os.open({str(trace)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)\n"
        "os.write(fd, (json.dumps({'cwd': os.getcwd(), 'args': sys.argv[1:]}) + '\\n').encode())\n"
        "os.close(fd)\n"
        f"os.execv({str(linker)!r}, [{driver!r}, *sys.argv[1:]])\n")
    wrapper = directory / "ld"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-I", str(script)])
                       + ' "$@"\n')
    wrapper.chmod(0o755)
    return wrapper


def arguments(parser):
    parser.add_argument("work", type=Path)
    parser.add_argument("--bald", type=Path, default=ROOT / "target/release/bald")
    parser.add_argument("--source", type=Path, help="clean checkout at --revision")
    parser.add_argument("--expect", type=Path, help="previous passing cases to preserve")
    parser.add_argument("--update", action="store_true", help="rewrite --expect with observed passes")
    parser.add_argument("--report-only", action="store_true", help="record findings without failing on compatibility gaps")


def validate(args, parser):
    if args.update and args.expect is None:
        parser.error("--update requires --expect")
    if args.report_only and (args.expect or args.update):
        parser.error("--report-only cannot be combined with --expect or --update")


def report(work, baseline, candidate, metadata, args):
    eligible = {name for name, result in baseline.items() if result["status"] == "PASS"}
    if not eligible:
        raise SystemExit(f"no reference tests passed; inspect {work} (not a successful run)")
    passing = {name for name in eligible if candidate.get(name, {}).get("status") == "PASS"}
    findings = sorted(eligible - passing)
    (work / "results.json").write_text(json.dumps(
        {"metadata": metadata, "reference": baseline, "bald": candidate}, indent=2) + "\n")
    (work / "findings.tsv").write_text("".join(
        f"{name}\t{candidate.get(name, {}).get('status', 'MISSING')}\n" for name in findings))
    (work / "bald-passes.txt").write_text("".join(f"{name}\n" for name in sorted(passing)))
    counts = {side: dict(collections.Counter(r["status"] for r in found.values()))
              for side, found in (("reference", baseline), ("bald", candidate))}
    print(f"{counts}; {len(findings)} reference-only passes; details: {work / 'results.json'}")
    if args.update:
        if not passing:
            raise SystemExit("refusing to establish an empty pass gate")
        args.expect.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "bald-passes.txt", args.expect)
        return 0
    if args.expect:
        expected = {line for line in args.expect.read_text().splitlines()
                    if line and not line.startswith("#")}
        if not expected:
            raise SystemExit(f"empty pass gate: {args.expect}")
        lost = sorted(expected - passing)
        for name in lost:
            print(f"lost: {name}")
        return int(bool(lost))
    return 0 if args.report_only else int(bool(findings))
