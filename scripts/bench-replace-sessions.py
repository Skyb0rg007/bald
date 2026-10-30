#!/usr/bin/env python3
"""Sessions of random source edits against the re-placing ELF patch.

Each step applies one edit to a workload (edits accumulate, and some steps
revert an earlier one), rebuilds it, and logs the main link through
scripts/replace-ld.py: its route, its time against a cold link of the same
inputs, why a patch declined and what trying cost, the output's size, and
whether the patched and cold outputs behave alike (both are run with
BALD_EDIT_TRACE=1, so the edited code prints when it runs).

usage: bench-replace-sessions.py WORKLOAD --work DIR --bald BALD --steps N
       [--seed S] [--log LOG] [--tree TREE --target-dir DIR --cc CC]
  WORKLOAD: bald-wasm (a dev build of bald's bald-wasm, from --tree, with
            --target-dir and the --cc linker wrapper it was built with),
            rust-small (a generated one-crate program), zstd (zstd's C
            library from the cargo registry, compiled -O0 -g without
            -ffunction-sections, linked with a driver), zstd-sections
            (the same with -ffunction-sections and --gc-sections).
The --cc wrapper must run `gcc -B<dir>` where <dir>/ld is replace-ld.py;
without --cc the harness makes one in --work.
"""
import argparse, glob, json, os, random, re, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
MARK = "/*bald-edit-{}*/"


# ---- Edits -----------------------------------------------------------------

RUST_FN = re.compile(r"^(\s*)(pub(\([\w: ]+\))?\s+)?((async|unsafe|extern \"C\")\s+)*fn\s+\w+")


def rust_sites(path):
    """Lines that open a function body, outside test code and macros."""
    lines = open(path).read().split("\n")
    sites = []
    for i, line in enumerate(lines):
        if "#[cfg(test)]" in line or "macro_rules!" in line:
            break
        if RUST_FN.match(line) and line.rstrip().endswith("{") and "const fn" not in line:
            sites.append(i)
    return sites


def c_sites(path):
    lines = open(path).read().split("\n")
    sites = []
    for i, line in enumerate(lines):
        if not line or line[0] in " \t#/*}" or line.startswith(("typedef", "struct", "enum", "static const")):
            continue
        if "(" not in line or line.rstrip().endswith((";", "\\")):
            continue
        if line.rstrip().endswith(") {"):
            sites.append(i)
        elif line.rstrip().endswith(")") and i + 1 < len(lines) and lines[i + 1] == "{":
            sites.append(i + 1)
    return sites


def rust_edit(kind, n, k, indent, rng):
    m = MARK.format(n)
    pad = indent + "    "
    if kind == "trace":
        return [f'{pad}if std::env::var_os("BALD_EDIT_TRACE").is_some() {{ eprintln!("edit {n}: {k}"); }} {m}'], []
    if kind == "fn":
        return [f"{pad}#[inline(never)] fn bald_edit_{n}(x: u64) -> u64 {{ x.wrapping_mul({k}) ^ {n} }} {m}",
                f'{pad}if std::env::var_os("BALD_EDIT_TRACE").is_some() {{ eprintln!("edit {n}: {{}}", bald_edit_{n}(std::hint::black_box({k}))); }} {m}'], []
    if kind == "generic":
        bits = rng.choice([8, 16, 32, 64])
        return [f'{pad}if std::env::var_os("BALD_EDIT_TRACE").is_some() {{ eprintln!("edit {n}: {{:?}}", (std::hint::black_box({k}u{bits}), [{k}i16; 3], Some("{n}"))); }} {m}'], []
    raise ValueError(kind)


def c_edit(kind, n, k, indent):
    m = MARK.format(n)
    if kind in ("trace", "generic"):
        return [f'    if (getenv("BALD_EDIT_TRACE")) fprintf(stderr, "edit {n}: {k}\\n"); {m}'], []
    if kind == "fn":
        top = [f"static unsigned long bald_edit_{n}(unsigned long x) {{ return x * {k}u ^ {n}u; }} {m}"]
        body = [f'    if (getenv("BALD_EDIT_TRACE")) fprintf(stderr, "edit {n}: %lu\\n", bald_edit_{n}({k}u)); {m}']
        return body, top
    raise ValueError(kind)


C_INCLUDES = "#include <stdio.h>\n#include <stdlib.h> /*bald-edit-includes*/"


class Session:
    def __init__(self, files, lang, rng):
        self.files, self.lang, self.rng = files, lang, rng
        self.live = []  # (n, path) of edits in place
        self.n = 0

    def apply(self, kind):
        """Apply one edit; returns a description, or None if no site took."""
        if kind == "revert":
            if not self.live:
                return None
            n, path = self.live.pop(self.rng.randrange(len(self.live)))
            self.remove(n, path)
            return f"revert {n} in {os.path.relpath(path, self.root)}"
        if kind == "tweak":
            if not self.live:
                return None
            n, path = self.rng.choice(self.live)
            text = open(path).read()
            new = re.sub(rf'("edit {n}: )(\d\d)', lambda m: m.group(1) + str(self.rng.randrange(10, 100)), text)
            new = re.sub(rf"(bald_edit_{n}\(x: u64\) -> u64 \{{ x\.wrapping_mul\()(\d\d)", lambda m: m.group(1) + str(self.rng.randrange(10, 100)), new)
            if new == text:
                return None
            open(path, "w").write(new)
            return f"tweak {n} in {os.path.relpath(path, self.root)}"
        for _ in range(200):
            path = self.rng.choice(self.files)
            sites = (rust_sites if self.lang == "rust" else c_sites)(path)
            if kind == "inside-generic":
                # A generic function's body: every crate that instantiates it
                # gets new code.
                text = open(path).read().split("\n")
                sites = [i for i in sites if re.search(r"fn\s+\w+\s*<", text[i])]
            if not sites:
                continue
            self.n += 1
            n, k = self.n, self.rng.randrange(10, 100)
            lines = open(path).read().split("\n")
            at = self.rng.choice(sites)
            indent = re.match(r"\s*", lines[at]).group(0)
            shape = "trace" if kind == "inside-generic" else kind
            body, top = (rust_edit(shape, n, k, indent, self.rng) if self.lang == "rust"
                         else c_edit(shape, n, k, indent))
            lines[at + 1:at + 1] = body
            if self.lang == "c":
                if C_INCLUDES.split("\n")[1] not in lines:
                    lines[0:0] = C_INCLUDES.split("\n")
                lines[2:2] = top
            open(path, "w").write("\n".join(lines))
            self.live.append((n, path))
            return f"{kind} {n} in {os.path.relpath(path, self.root)}:{at + 1}"
        return None

    def remove(self, n, path):
        mark = MARK.format(n)
        lines = [l for l in open(path).read().split("\n") if not l.endswith(mark)]
        open(path, "w").write("\n".join(lines))

    def undo_last(self):
        n, path = self.live.pop()
        self.remove(n, path)


# Edit mix: mostly small body edits, as a developer makes them.
KINDS = [("trace", 30), ("tweak", 20), ("fn", 15), ("generic", 10), ("inside-generic", 5),
         ("revert", 15), ("multi", 10)]


def pick(rng, lang):
    kinds = [(k, w) for k, w in KINDS if not (lang == "c" and k in ("generic", "inside-generic"))]
    return rng.choices([k for k, _ in kinds], [w for _, w in kinds])[0]


# ---- Workloads -------------------------------------------------------------

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def make_cc(work):
    aux = os.path.join(work, "aux")
    os.makedirs(aux, exist_ok=True)
    ld = os.path.join(aux, "ld")
    if not os.path.exists(ld):
        os.symlink(os.path.join(HERE, "replace-ld.py"), ld)
    cc = os.path.join(work, "cc-replace")
    with open(cc, "w") as f:
        f.write(f"""#!/bin/sh
# gcc driving replace-ld.py, without rustc's self-contained lld.
for a in "$@"; do
  case "$a" in -fuse-ld=*|-B*gcc-ld*) ;; *) set -- "$@" "$a";; esac
  shift
done
exec gcc -B{aux}/ "$@"
""")
    os.chmod(cc, 0o755)
    return cc


def wasm_objects(work):
    """Small wasm objects for bald-wasm to link in its smoke test."""
    d = os.path.join(work, "wasm-in")
    os.makedirs(d, exist_ok=True)
    sources = {
        "a.c": "int helper(int);\nint table[4] = {1, 2, 3, 4};\nint run(int x) { return helper(x) + table[x & 3]; }\n",
        "b.c": "static int square(int x) { return x * x; }\nint helper(int x) { return square(x) - 1; }\n",
        "c.c": "const char *name(void) { return \"smoke\"; }\nint run(int);\nint start(void) { return run(3) + name()[0]; }\n",
    }
    objects = []
    for name, text in sources.items():
        src = os.path.join(d, name)
        open(src, "w").write(text)
        obj = src[:-2] + ".o"
        r = run(["clang", "--target=wasm32", "-O1", "-c", src, "-o", obj])
        assert r.returncode == 0, r.stderr
        objects.append(obj)
    return objects


class Workload:
    """files: sources edits may touch; build(): rebuild, (ok, stderr)."""
    match = "."
    smoke = []
    lang = "rust"


class BaldWasm(Workload):
    match = r"^bald_wasm-"
    lang = "rust"

    def __init__(self, a, work):
        self.tree, self.target, self.cc = a.tree, a.target_dir, a.cc
        # The workspace crates bald-wasm is built from.
        r = run(["cargo", "tree", "-p", "bald-wasm", "--no-default-features", "-e", "normal",
                 "--prefix", "none", "--format", "{p}"], cwd=self.tree)
        assert r.returncode == 0, r.stderr
        crates = set()
        for line in r.stdout.split("\n"):
            m = re.match(r"(\S+) v\S+ \((/[^)]+)\)", line)
            if m and m.group(2).startswith(self.tree):
                crates.add(m.group(2))
        self.files = sorted(f for c in crates for f in glob.glob(f"{c}/src/**/*.rs", recursive=True))
        self.root = self.tree
        objects = wasm_objects(work)
        self.smoke = [{"argv": ["OUT", *objects, "-o", "TMP", "--no-entry", "--export-all"],
                       "env": {"BALD_EDIT_TRACE": "1"}}]

    def build(self, env):
        env = dict(env, RUSTFLAGS=f"-C linker={self.cc}", CARGO_TARGET_DIR=self.target)
        r = run(["cargo", "build", "-q", "-p", "bald-wasm", "--bin", "bald-wasm", "--no-default-features"],
                cwd=self.tree, env=env)
        return r.returncode == 0, r.stderr


SMALL = {
    "Cargo.toml": '[package]\nname = "smallprog"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\n',
    "src/main.rs": """mod parse;
mod stats;
mod report;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = "the quick brown fox jumps over the lazy dog the end 42 17 99";
    let words = parse::words(text);
    let numbers = parse::numbers(&words);
    let summary = stats::summarize(&words, &numbers);
    println!("{}", report::render(&summary));
    if args.get(1).map(String::as_str) == Some("panic") {
        report::fail(&summary);
    }
}
""",
    "src/parse.rs": """pub fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

pub fn numbers(words: &[String]) -> Vec<u64> {
    words.iter().filter_map(|w| w.parse().ok()).collect()
}
""",
    "src/stats.rs": """use std::collections::BTreeMap;

pub struct Summary {
    pub counts: BTreeMap<String, usize>,
    pub total: u64,
    pub longest: String,
}

pub fn summarize(words: &[String], numbers: &[u64]) -> Summary {
    let mut counts = BTreeMap::new();
    for w in words {
        *counts.entry(w.clone()).or_insert(0) += 1;
    }
    Summary { counts, total: numbers.iter().sum(), longest: longest(words) }
}

fn longest(words: &[String]) -> String {
    words.iter().max_by_key(|w| w.len()).cloned().unwrap_or_default()
}
""",
    "src/report.rs": """use crate::stats::Summary;

pub fn render(summary: &Summary) -> String {
    let mut out = format!("total {} longest {}", summary.total, summary.longest);
    for (word, count) in &summary.counts {
        out.push_str(&format!(" {word}={count}"));
    }
    out
}

#[inline(never)]
pub fn fail(summary: &Summary) -> ! {
    deeper(summary.total)
}

#[inline(never)]
fn deeper(total: u64) -> ! {
    panic!("failing with {total}")
}
""",
}


class RustSmall(Workload):
    lang = "rust"
    match = r"^smallprog-"

    def __init__(self, a, work):
        self.root = os.path.join(work, "smallprog")
        if not os.path.exists(self.root):
            for name, text in SMALL.items():
                path = os.path.join(self.root, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                open(path, "w").write(text)
        self.cc = a.cc
        self.files = sorted(glob.glob(f"{self.root}/src/*.rs"))
        self.smoke = [{"argv": ["OUT"], "env": {"BALD_EDIT_TRACE": "1"}},
                      {"argv": ["OUT", "panic"], "env": {"BALD_EDIT_TRACE": "1", "RUST_BACKTRACE": "1"}}]

    def build(self, env):
        env = dict(env, RUSTFLAGS=f"-C linker={self.cc}", CARGO_TARGET_DIR=os.path.join(self.root, "target"))
        r = run(["cargo", "build", "-q"], cwd=self.root, env=env)
        return r.returncode == 0, r.stderr


ZSTD_DRIVER = r"""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zstd.h"
#include "zdict.h"

int main(void) {
    size_t n = 1 << 18;
    char *src = malloc(n);
    unsigned long x = 12345;
    for (size_t i = 0; i < n; i++) {
        x = x * 6364136223846793005UL + 1442695040888963407UL;
        src[i] = "abcdefghij  \n"[(x >> 33) % 13];
    }
    size_t cap = ZSTD_compressBound(n);
    char *dst = malloc(cap), *back = malloc(n);
    for (int level = 1; level <= 19; level += 6) {
        size_t c = ZSTD_compress(dst, cap, src, n, level);
        size_t d = ZSTD_decompress(back, n, dst, c);
        printf("level %d: %zu -> %zu, %s\n", level, n, c, d == n && !memcmp(src, back, n) ? "ok" : "BAD");
    }
    size_t sizes[64];
    for (int i = 0; i < 64; i++) sizes[i] = 2048;
    char dict[4096];
    size_t ds = ZDICT_trainFromBuffer(dict, sizeof dict, src, sizes, 64);
    printf("dict %s %zu\n", ZDICT_isError(ds) ? "error" : "ok", ZDICT_isError(ds) ? 0 : ds);
    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1);
    size_t c = ZSTD_compress2(cctx, dst, cap, src, n);
    printf("stream %zu frame %llu\n", c, (unsigned long long)ZSTD_getFrameContentSize(dst, c));
    ZSTD_freeCCtx(cctx);
    return 0;
}
"""


class Zstd(Workload):
    lang = "c"
    match = r"^zstd-driver$"

    def __init__(self, a, work, sections):
        self.sections = sections
        self.root = os.path.join(work, "zstd")
        self.cc = a.cc
        if not os.path.exists(self.root):
            found = sorted(glob.glob(os.path.expanduser("~/.cargo/registry/src/*/zstd-sys-*/zstd/lib")))
            assert found, "no zstd sources in the cargo registry"
            shutil.copytree(found[-1], os.path.join(self.root, "lib"))
            open(os.path.join(self.root, "driver.c"), "w").write(ZSTD_DRIVER)
        lib = os.path.join(self.root, "lib")
        dirs = ["common", "compress", "decompress", "dictBuilder"]
        self.sources = sorted(f for d in dirs for f in glob.glob(f"{lib}/{d}/*.c")) + [os.path.join(self.root, "driver.c")]
        self.files = [f for f in self.sources if not f.endswith("driver.c")]
        self.smoke = [{"argv": ["OUT"], "env": {"BALD_EDIT_TRACE": "1"}}]

    def build(self, env):
        lib = os.path.join(self.root, "lib")
        flags = ["-O0", "-g", "-fPIE", "-DZSTD_DISABLE_ASM", "-DZSTD_MULTITHREAD=0",
                 f"-I{lib}", f"-I{lib}/common"]
        if self.sections:
            flags += ["-ffunction-sections", "-fdata-sections"]
        objdir = os.path.join(self.root, "obj-sections" if self.sections else "obj")
        os.makedirs(objdir, exist_ok=True)
        objects, jobs = [], []
        for src in self.sources:
            obj = os.path.join(objdir, os.path.relpath(src, self.root).replace("/", "_")[:-2] + ".o")
            objects.append(obj)
            if not os.path.exists(obj) or os.path.getmtime(obj) < os.path.getmtime(src):
                jobs.append(subprocess.Popen(["gcc", *flags, "-c", src, "-o", obj],
                                             stderr=subprocess.PIPE, text=True))
        errors = "".join(j.communicate()[1] for j in jobs if j.wait() != 0)
        if errors:
            return False, errors
        link = [self.cc, "-pie", "-o", os.path.join(self.root, "zstd-driver"), *objects]
        if self.sections:
            link.append("-Wl,--gc-sections")
        r = run(link, env=env)
        return r.returncode == 0, r.stderr


# ---- The session -----------------------------------------------------------

def main():
    p = argparse.ArgumentParser()
    p.add_argument("workload", choices=["bald-wasm", "rust-small", "zstd", "zstd-sections"])
    p.add_argument("--work", required=True)
    p.add_argument("--bald", required=True)
    p.add_argument("--steps", type=int, default=30)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--log")
    p.add_argument("--tree")
    p.add_argument("--target-dir")
    p.add_argument("--cc")
    p.add_argument("--extra", default="--incremental", help="arguments for both links")
    a = p.parse_args()
    a.work = os.path.abspath(a.work)
    os.makedirs(a.work, exist_ok=True)
    a.cc = a.cc or make_cc(a.work)
    log = a.log or os.path.join(a.work, f"{a.workload}.jsonl")
    w = {"bald-wasm": lambda: BaldWasm(a, a.work), "rust-small": lambda: RustSmall(a, a.work),
         "zstd": lambda: Zstd(a, a.work, False), "zstd-sections": lambda: Zstd(a, a.work, True)}[a.workload]()
    rng = random.Random(a.seed)
    session = Session(w.files, w.lang, rng)
    session.root = w.root
    env = dict(os.environ, HIST_BALD=os.path.abspath(a.bald), HIST_LOG=log, HIST_MATCH=w.match,
               HIST_EXTRA=a.extra, HIST_SMOKE=json.dumps(w.smoke), DEBUGINFOD_URLS="")
    env.pop("BALD_CACHE", None)
    try:
        ok, err = w.build(dict(env, HIST_COMMIT="0 baseline"))
        assert ok, err[-3000:]
        for step in range(1, a.steps + 1):
            kind = pick(rng, w.lang)
            edits = [session.apply("trace") for _ in range(3)] if kind == "multi" else [session.apply(kind)]
            edits = [e for e in edits if e]
            if not edits:
                continue
            t = time.perf_counter()
            # Alternate which link runs first: the first reads cold inputs.
            env["HIST_ORDER"] = str(step)
            ok, err = w.build(dict(env, HIST_COMMIT=f"{step} {kind}"))
            while not ok and session.live and kind not in ("revert", "tweak"):
                # An edit this harness could not compile: drop it, try again.
                session.undo_last()
                sys.stderr.write(f"step {step}: dropped an edit that does not build\n{err[-600:]}\n")
                ok, err = w.build(dict(env, HIST_COMMIT=f"{step} {kind}"))
            assert ok, err[-3000:]
            print(f"step {step}: {'; '.join(edits)} ({time.perf_counter() - t:.0f} s)", flush=True)
    finally:
        # Leave the tree as it was.
        while session.live:
            session.undo_last()
    summarize(log)


def summarize(log):
    with open(log) as source:
        rows = [json.loads(l) for l in source]
    if any(not r["cold_ok"] or r.get("smoke_same") is False or r.get("smoke_crashed") for r in rows):
        raise RuntimeError("session contains failed cold links or invalid outputs; see " + log)
    print(f"{'step':16} {'route':8} {'relink':>8} {'cold':>8} {'ratio':>6} {'tried':>7} {'size MB':>8} same  why")
    for r in rows:
        tried = r["phases"].get("replace-declined")
        why = (r["decline"] or r["not_tried"] or [""])[0][:70]
        print(f"{r['commit'][:16]:16} {r['route']:8} {r['cached_ms']:8.0f} {r['cold_ms']:8.0f} "
              f"{r['cached_ms'] / r['cold_ms']:6.2f} {tried or 0:7.0f} {r['size'] / 1e6:8.1f} "
              f"{str(r.get('smoke_same', '-')):5} {why}")
    # The first link creates the cache: the session's relinks follow it.
    relinks = rows[1:]
    if relinks:
        routes = {}
        for r in relinks:
            routes[r["route"]] = routes.get(r["route"], 0) + 1
        ratios = sorted(r["cached_ms"] / r["cold_ms"] for r in relinks)
        cached, cold = sum(r["cached_ms"] for r in relinks), sum(r["cold_ms"] for r in relinks)
        print(f"{len(relinks)} relinks {routes}: median {ratios[len(ratios) // 2]:.2f} of cold, "
              f"total {cached / 1e3:.1f} s against {cold / 1e3:.1f} s cold ({cached / cold:.2f}), "
              f"{sum(x > 1 for x in ratios)} slower than cold, "
              f"behaviour {'the same' if all(r.get('smoke_same', True) for r in relinks) else 'DIFFERENT'}"
              + (", outputs CRASHED" if any(r.get('smoke_crashed') for r in relinks) else ""))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--summarize":
        summarize(sys.argv[2])
    else:
        main()
