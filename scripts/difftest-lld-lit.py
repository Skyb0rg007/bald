#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Run LLD's own lit test suite against bald, differentially.

LLD's tests (lld/test/{ELF,wasm,COFF,MachO}) are thousands of hand-written
edge cases, most of them pinning a bug or a feature bald has to match. Their
CHECK lines expect LLD's exact addresses, so running them against bald as-is
mostly reports layout noise. This harness instead runs every test with the
real reference LLD and, at each linker invocation, also runs bald with the
same arguments (see lld_lit_shim.py). The report then compares the two per
invocation:

- crash: bald panicked, died on a signal or timed out.
- rejects: the reference linked, bald failed.
- accepts: the reference failed, bald linked. Many of these are deliberate
  lld error tests, so they are listed with LLD's message.
- warns: one linker warned and the other did not.
- facts: both linked ELF outputs, compared on address-independent properties
  (elf_facts.py): sections, flags, segments, dynamic tags, symbols and
  versions, section-relative symbol values, relocation types and metadata
  section contents.
- verify: consistency rules (elf_verify.py) bald's output breaks and LLD's
  output of the same link keeps.

`--mode strict` instead runs bald alone and lets lit's CHECK lines judge it.

The reference is the pinned toolchain's rust-lld (the same LLD 23 the
integration tests use), and the LLVM tools must be the same major version:
`apt-get install llvm-23 llvm-23-tools` from apt.llvm.org provides them. Check
out LLD's tests at the reference's tag, for example:

    git clone --depth 1 --filter=blob:none --sparse --branch llvmorg-23.1.1 \\
        https://github.com/llvm/llvm-project.git && \\
        git -C llvm-project sparse-checkout set --no-cone /lld/test/

Usage:
    difftest-lld-lit.py run --suite llvm-project/lld/test --work DIR [ELF ...]
    difftest-lld-lit.py report --work DIR
"""

import argparse
import glob
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elf_facts  # noqa: E402
import elf_verify  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLAVORS = ("ld.lld", "lld-link", "ld64.lld", "wasm-ld")
SITE = """\
import os
import lit.util

def path(p):
    return p

config.have_dia_sdk = False
config.llvm_src_root = {src!r}
config.llvm_obj_root = {obj!r}
config.llvm_tools_dir = {tools!r}
config.llvm_libs_dir = ""
config.llvm_shlib_dir = ""
config.llvm_shlib_ext = ".so"
config.lit_tools_dir = ""
config.enable_backtrace = True
config.errc_messages = ""
config.lld_obj_root = {obj!r}
config.lld_libs_dir = ""
config.lld_tools_dir = {bin!r}
config.host_triple = "x86_64-unknown-linux-gnu"
config.target_triple = "x86_64-unknown-linux-gnu"
config.python_executable = {python!r}
config.have_zlib = True
config.have_zstd = True
config.have_libxml2 = False
config.sizeof_void_p = 8
config.ld_lld_default_mingw = False
config.build_examples = False
config.has_plugins = False
config.linked_bye_extension = False
config.enable_threads = True

import lit.llvm
lit.llvm.initialize(lit_config, config)
for name in ("BALD_LIT_MODE", "BALD_LIT_REF_DIR", "BALD_LIT_BALD_DIR",
             "BALD_LIT_CAPTURE", "BALD_LIT_CACHE", "BALD_PERSONALITY",
             "BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL"):
    if name in os.environ:
        config.environment[name] = os.environ[name]
lit_config.load_config(config, os.path.join({suite!r}, "lit.cfg.py"))
"""


def default_reference():
    found = sorted(glob.glob(os.path.join(ROOT, "target", "reference-lld", "*", "ld.lld")))
    if found:
        return os.path.dirname(found[-1])
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True,
                             text=True, cwd=ROOT).stdout.strip()
    return os.path.join(sysroot, "lib", "rustlib", "x86_64-unknown-linux-gnu", "bin")


# LLD targets bald does not link (lit feature names).
UNSUPPORTED_TARGETS = ("mips", "hexagon", "amdgpu", "avr", "msp430")


def unsupported_tests(suite):
    pat = re.compile(r"^\s*(#|//|;)\s*REQUIRES:.*\b(" + "|".join(UNSUPPORTED_TARGETS)
                     + r")\b", re.M)
    out = []
    for root, dirs, files in os.walk(suite):
        dirs[:] = [d for d in dirs if d != "Inputs"]
        for name in files:
            path = os.path.join(root, name)
            try:
                with open(path, errors="replace") as f:
                    if pat.search(f.read(20000)):
                        out.append(os.path.relpath(path, suite))
            except OSError:
                pass
    return sorted(out)


def link_dir(path, target_for):
    os.makedirs(path, exist_ok=True)
    for flavor in FLAVORS:
        dest = os.path.join(path, flavor)
        if os.path.lexists(dest):
            os.remove(dest)
        os.symlink(target_for(flavor), dest)


def cmd_run(opts):
    work = os.path.abspath(opts.work)
    suite = os.path.abspath(opts.suite)
    bald = os.path.abspath(opts.bald)
    if not os.path.isfile(bald):
        sys.exit(f"no bald binary at {bald}; build it or pass --bald")
    ref = opts.reference or default_reference()
    if not os.path.exists(os.path.join(ref, "ld.lld")):
        rust_lld = os.path.join(ref, "rust-lld")
        ref = os.path.join(work, "ref")
        link_dir(ref, lambda f: rust_lld)
    link_dir(os.path.join(work, "bald"), lambda f: bald)

    shim = os.path.join(ROOT, "scripts", "lld_lit_shim.py")
    bindir = os.path.join(work, "bin")
    os.makedirs(bindir, exist_ok=True)
    for flavor in FLAVORS:
        dest = os.path.join(bindir, flavor)
        with open(dest, "w") as f:
            f.write(f"#!/bin/sh\nexec {sys.executable} -I {shim} {flavor} \"$@\"\n")
        os.chmod(dest, 0o755)

    obj = os.path.join(work, "obj")
    os.makedirs(os.path.join(obj, "test"), exist_ok=True)
    with open(os.path.join(obj, "test", "lit.site.cfg.py"), "w") as f:
        f.write(SITE.format(src=os.path.dirname(os.path.dirname(suite)), obj=obj,
                            tools=opts.llvm_bin, bin=bindir, python=sys.executable,
                            suite=suite))
    capture = os.path.join(work, "capture")
    os.makedirs(capture, exist_ok=True)
    env = dict(os.environ, BALD_LIT_MODE=opts.mode, BALD_LIT_REF_DIR=ref,
               BALD_LIT_BALD_DIR=os.path.join(work, "bald"),
               BALD_LIT_CAPTURE=capture,
               BALD_LIT_CACHE="on" if opts.cache else "off",
               PATH=opts.llvm_bin + os.pathsep + os.environ["PATH"])
    dirs = [os.path.join(obj, "test", d) for d in (opts.tests or ["ELF"])]
    lit = os.path.join(opts.llvm_bin, "lit")
    result = os.path.join(work, f"lit-{opts.mode}.json")
    cmd = [lit, "-s", f"-j{opts.jobs}", "-o", result, *dirs]
    if not opts.all_targets:
        skip = unsupported_tests(suite)
        if skip:
            cmd[1:1] = ["--filter-out", "|".join(re.escape(t) for t in skip)]
            print(f"skipping {len(skip)} tests for targets bald does not link")
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, env=env).returncode



def crashed(side):
    rc = side["rc"]
    return (rc == "timeout" or (isinstance(rc, int) and (rc < 0 or rc == 101))
            or "panicked at" in side["stderr"] or "RUST_BACKTRACE" in side["stderr"])


def ok(side):
    return side["rc"] == 0


def first_line(stderr, word):
    for line in stderr.splitlines():
        if word in line:
            return line.strip()
    lines = [l for l in stderr.splitlines() if l.strip()]
    return lines[0].strip() if lines else ""


# bald's error categories, most likely to be a bald defect first.
CATEGORIES = ("internal-invariant", "malformed-input", "invalid-invocation",
              "unsupported-feature", "environment")
# Failures that come from the machine running the suite, not from bald.
ENVIRONMENT = ("LTO requires a shared helper", "cannot execute plugin host",
               "bald-lto-build")


def error_category(line):
    if any(text in line for text in ENVIRONMENT):
        return "environment"
    m = re.search(r"error\[([a-z-]+)\]", line)
    return m.group(1) if m else "other"


def signature(line):
    """A message with paths, numbers and quoted names folded, for clustering."""
    line = re.sub(r"^\S*?(ld\.lld|bald|lld-link|wasm-ld|ld64\.lld)\S*:\s*", "", line)
    line = re.sub(r"(/[^\s:'\"`]+)+", "<path>", line)
    line = re.sub(r"0x[0-9a-fA-F]+|\b\d+\b", "N", line)
    line = re.sub(r"'[^']*'|`[^`]*'|\"[^\"]*\"", "<q>", line)
    return line[:160]


def classify(inv_dir):
    with open(os.path.join(inv_dir, "meta.json")) as f:
        m = json.load(f)
    r, b = m["ref"], m["bald"]
    base = {"test": m["test"], "dir": inv_dir, "flavor": m["flavor"],
            "args": m["args"]}
    if crashed(b):
        return dict(base, kind="crash", detail=first_line(b["stderr"], "panicked")
                    or f"rc={b['rc']}")
    if ok(r) and not ok(b):
        detail = first_line(b["stderr"], "error")
        return dict(base, kind="rejects", detail=detail, category=error_category(detail))
    if not ok(r) and ok(b):
        return dict(base, kind="accepts", detail=first_line(r["stderr"], "error"))
    if not ok(r) and not ok(b):
        return dict(base, kind="both-fail")
    out = dict(base, kind="same")
    rw = "warning:" in r["stderr"]
    bw = "warning:" in b["stderr"]
    if rw != bw:
        out["warns"] = ("ref: " + first_line(r["stderr"], "warning:")) if rw \
            else ("bald: " + first_line(b["stderr"], "warning:"))
    rf, bf = r.get("file"), b.get("file")
    if rf in (None, "too-large") or bf in (None, "too-large"):
        if (rf is None) != (bf is None):
            out["facts"] = {"output": (["ref wrote it"] if rf else [],
                                       ["bald wrote it"] if bf else [])}
        return out
    try:
        fr = elf_facts.facts(os.path.join(inv_dir, rf))
        fb = elf_facts.facts(os.path.join(inv_dir, bf))
    except elf_facts.NotElf:
        with open(os.path.join(inv_dir, rf), "rb") as f1, \
                open(os.path.join(inv_dir, bf), "rb") as f2:
            a, c = f1.read(), f2.read()
        if a[:4] == b"\x7fELF" or c[:4] == b"\x7fELF":
            out["facts"] = {"format": (["ref ELF" if a[:4] == b"\x7fELF" else "ref other"],
                                       ["bald ELF" if c[:4] == b"\x7fELF" else "bald other"])}
        return out
    except Exception as e:  # malformed output is itself a finding
        out["facts"] = {"unreadable": ([], [f"{type(e).__name__}: {e}"])}
        return out
    diff = elf_facts.compare(fr, fb)
    # Rules bald's output breaks and LLD's, from the same inputs, does not.
    ref_rules = {rule for rule, _ in elf_verify.check(os.path.join(inv_dir, rf)) or []}
    broken = [f"{rule}: {msg}" for rule, msg in elf_verify.check(os.path.join(inv_dir, bf)) or []
              if rule not in ref_rules]
    if broken:
        diff["verify"] = ([], broken)
    if diff:
        out["facts"] = diff
    return out


# Categories where two correct linkers routinely differ.
LOW_SIGNAL = {"alloc-order", "section-align", "section-sizes", "segment-align",
              "load-shapes", "empty-sections", "linker-symbols"}


def ordered(fact_tests):
    return sorted(fact_tests, key=lambda c: (c in LOW_SIGNAL, c != "verify",
                                             -len(fact_tests[c])))


def cmd_report(opts):
    work = os.path.abspath(opts.work)
    invs = sorted(glob.glob(os.path.join(work, "capture", "*", "*", "meta.json")))
    with ProcessPoolExecutor() as pool:
        rows = list(pool.map(classify, [os.path.dirname(p) for p in invs],
                             chunksize=16))
    kinds = Counter(r["kind"] for r in rows)
    fact_tests = defaultdict(set)
    fact_examples = defaultdict(list)
    for r in rows:
        for cat, (only_ref, only_bald) in r.get("facts", {}).items():
            fact_tests[cat].add(r["test"])
            if len(fact_examples[cat]) < 400:
                fact_examples[cat].append((r["test"], r["dir"], only_ref[:6], only_bald[:6]))
    tests = {r["test"] for r in rows}

    def by_test(kind):
        out = defaultdict(list)
        for r in rows:
            if r["kind"] == kind:
                out[r["test"]].append(r)
        return out

    lines = ["# LLD lit differential report", "",
             f"{len(rows)} linker invocations in {len(tests)} tests.", "",
             "| Outcome | Invocations | Tests |", "|---|---:|---:|"]
    for kind in ("crash", "rejects", "accepts", "both-fail", "same"):
        lines.append(f"| {kind} | {kinds[kind]} | {len(by_test(kind))} |")
    warn_tests = {r["test"] for r in rows if "warns" in r}
    lines.append(f"| warning parity | {sum('warns' in r for r in rows)} | {len(warn_tests)} |")
    lines += ["", "Each invocation ran both linkers on the same inputs; later RUN lines saw "
              "LLD's outputs. `rejects` and `accepts` compare exit status only.", ""]
    lines += ["", "Output fact categories that differ (both linked):", "",
              "| Category | Tests |", "|---|---:|"]
    for cat in ordered(fact_tests):
        note = " (layout policy; low signal)" if cat in LOW_SIGNAL else ""
        lines.append(f"| {cat}{note} | {len(fact_tests[cat])} |")

    sections = [("crash", None, "Crashes")]
    sections += [("rejects", c, f"Bald rejects, LLD links: error[{c}]")
                 for c in (*CATEGORIES, "other")]
    sections.append(("accepts", None, "Bald links, LLD rejects"))
    lines += ["", "| Bald rejects, by bald's error category | Tests |", "|---|---:|"]
    for _, c, _ in sections[1:-1]:
        n = len({r["test"] for r in rows if r.get("category") == c})
        if n:
            lines.append(f"| {c} | {n} |")
    for kind, category, title in sections:
        groups = defaultdict(list)
        for r in rows:
            if r["kind"] == kind and r.get("category") == category:
                groups[signature(r["detail"])].append(r)
        if not groups:
            continue
        lines += ["", f"## {title}", ""]
        for sig, rs in sorted(groups.items(), key=lambda kv: -len({r['test'] for r in kv[1]})):
            ts = sorted({r["test"] for r in rs})
            lines.append(f"- **{len(ts)} tests** `{sig}`")
            lines.append(f"  - e.g. {rs[0]['detail'][:300]}")
            lines.append(f"  - tests: {', '.join(ts[:12])}{' ...' if len(ts) > 12 else ''}")
            lines.append(f"  - capture: {rs[0]['dir']}")

    lines += ["", "## Output fact differences", ""]
    for cat in ordered(fact_tests):
        lines += [f"### {cat} ({len(fact_tests[cat])} tests)", ""]
        seen = set()
        for test, d, only_ref, only_bald in fact_examples[cat]:
            if test in seen:
                continue
            seen.add(test)
            if len(seen) > opts.examples:
                break
            lines.append(f"- `{test}` ({d})")
            for x in only_ref:
                lines.append(f"  - lld:  `{x[:200]}`")
            for x in only_bald:
                lines.append(f"  - bald: `{x[:200]}`")
        lines.append("")

    lines += ["## Warning parity", ""]
    for r in rows:
        if "warns" in r:
            lines.append(f"- `{r['test']}`: {r['warns'][:200]}")

    with open(os.path.join(work, "report.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(work, "report.json"), "w") as f:
        json.dump(rows, f, indent=1)
    summary = next((i for i, line in enumerate(lines) if line.startswith("## ")), len(lines))
    print("\n".join(lines[:summary]))
    print(f"\nfull report: {os.path.join(work, 'report.md')}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run the lit suite through the shim")
    run.add_argument("--suite", required=True, help="llvm-project/lld/test")
    run.add_argument("--work", required=True)
    run.add_argument("--bald", default=next(
        (p for p in (os.path.join(ROOT, "target", d, "bald") for d in ("release", "ci-test"))
         if os.path.isfile(p)), os.path.join(ROOT, "target", "release", "bald")))
    run.add_argument("--reference", help="directory with the reference LLD drivers "
                     "(default: target/reference-lld, else the toolchain's rust-lld)")
    run.add_argument("--llvm-bin", default="/usr/lib/llvm-23/bin")
    run.add_argument("--mode", choices=("diff", "strict"), default="diff")
    run.add_argument("--cache", action="store_true",
                     help="leave bald's incremental cache on (default: off)")
    run.add_argument("--all-targets", action="store_true",
                     help="also run tests for targets bald does not link "
                     f"({', '.join(UNSUPPORTED_TARGETS)})")
    run.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    run.add_argument("tests", nargs="*", help="suite subdirectories or test paths "
                     "relative to lld/test (default: ELF)")
    rep = sub.add_parser("report", help="summarize a diff run")
    rep.add_argument("--work", required=True)
    rep.add_argument("--examples", type=int, default=25,
                     help="tests shown per fact category")
    opts = ap.parse_args()
    if opts.cmd == "run":
        sys.exit(cmd_run(opts))
    cmd_report(opts)


if __name__ == "__main__":
    main()
