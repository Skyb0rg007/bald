"""Stands in for an LLD driver inside lld's lit tests (see difftest-lld-lit.py).

The runner installs `ld.lld`, `lld-link`, `ld64.lld` and `wasm-ld` wrappers that
run this file with the flavor first. BALD_LIT_MODE picks what an invocation
does:

- `diff`: run bald (as the same flavor) with its output redirected into the
  capture directory, then run the reference LLD with the original arguments
  and hand its exit status and streams back to the test. Later RUN lines and
  FileCheck therefore see exactly what the reference produced, so one
  divergence cannot hide the invocations after it. Both outputs and both
  results are kept for `difftest-lld-lit.py report`.
- `strict`: run only bald, so lit's own CHECK lines judge bald.
- `ref`: run only the reference.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time

# The wrappers run this file with `python -I`, which leaves its directory off
# sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from linker_args import redirect  # noqa: E402

KEEP_BYTES = 64 << 20
TIMEOUT = 300


def test_key(args, cwd):
    """The lit test an invocation belongs to, from its %t paths."""
    pat = re.compile(r"/test/([^ ]+?)/Output/([^/ ]+?)\.tmp")
    for text in [cwd, *args]:
        m = pat.search(text)
        if m:
            return f"{m.group(1)}/{m.group(2)}"
    return "unknown"


def run(cmd, stdin, env, merged=False):
    """Exit status, stdout, stderr and seconds; `merged` keeps 2>&1 order."""
    start = time.monotonic()
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT if merged else subprocess.PIPE,
                           env=env, timeout=TIMEOUT)
        rc, out, err = p.returncode, p.stdout, p.stderr or b""
        if merged:
            err = out
    except subprocess.TimeoutExpired as e:
        rc, out, err = "timeout", e.stdout or b"", e.stderr or b""
    return rc, out, err, time.monotonic() - start


def keep(path, dest):
    try:
        if os.path.isfile(path) and os.path.getsize(path) <= KEEP_BYTES:
            shutil.copyfile(path, dest)
            return os.path.basename(dest)
        if os.path.isfile(path):
            return "too-large"
    except OSError:
        pass
    return None


def text(b):
    b = b if len(b) < 20000 else b[:10000] + b"\n...\n" + b[-10000:]
    return b.decode("utf-8", "replace")


def main():
    flavor, args = sys.argv[1], sys.argv[2:]
    mode = os.environ.get("BALD_LIT_MODE", "diff")
    ref = os.path.join(os.environ["BALD_LIT_REF_DIR"], flavor)
    bald = os.path.join(os.environ["BALD_LIT_BALD_DIR"], flavor)
    if mode == "ref":
        os.execv(ref, [ref, *args])
    env = dict(os.environ)
    if os.environ.get("BALD_LIT_CACHE") != "on":
        env["BALD_CACHE"] = "off"
    if mode == "strict":
        os.execve(bald, [bald, *args], env)

    stdin = None
    if any(a == "-" or "/dev/stdin" in a or "/proc/self/fd/0" in a for a in args):
        stdin = sys.stdin.buffer.read()
    cwd = os.getcwd()
    key = test_key(args, cwd)
    inv = os.path.join(os.environ["BALD_LIT_CAPTURE"],
                       key.replace("/", "__"),
                       f"{time.time_ns()}-{os.getpid()}")
    os.makedirs(inv, exist_ok=True)
    side = os.path.join(inv, "bald.out")
    bald_args, original = redirect(flavor, args, side)
    if original in ("-", "/dev/null"):
        bald_args = args

    b_rc, b_out, b_err, b_time = run([bald, *bald_args], stdin, env)
    try:
        merged = os.path.samestat(os.fstat(1), os.fstat(2))
    except OSError:
        merged = False
    r_rc, r_out, r_err, r_time = run([ref, *args], stdin, os.environ, merged)

    out_path = None
    if original and original not in ("-", "/dev/null"):
        out_path = original if os.path.isabs(original) else os.path.join(cwd, original)
    meta = {
        "test": key, "flavor": flavor, "cwd": cwd, "args": args,
        "bald_args": bald_args, "output": out_path,
        "ref": {"rc": r_rc, "stderr": text(r_err), "stdout": text(r_out),
                "seconds": round(r_time, 3),
                "file": keep(out_path, os.path.join(inv, "ref.out"))
                if out_path else None},
        "bald": {"rc": b_rc, "stderr": text(b_err), "stdout": text(b_out),
                 "seconds": round(b_time, 3),
                 "file": "bald.out" if os.path.isfile(side) else None},
    }
    if meta["bald"]["file"] and os.path.getsize(side) > KEEP_BYTES:
        os.remove(side)
        meta["bald"]["file"] = "too-large"
    with open(os.path.join(inv, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    sys.stdout.buffer.write(r_out)
    if not merged:
        sys.stderr.buffer.write(r_err)
    sys.exit(r_rc if isinstance(r_rc, int) and r_rc >= 0 else 1)


if __name__ == "__main__":
    main()
