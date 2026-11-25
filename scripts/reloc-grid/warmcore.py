"""Shared machinery of the grids' warm mode (warm-versus-cold incremental
relinks): cell sampling, the fast-path verdict bald reports under --stats,
divergence judging, rules and the report, and the driver around them (the
per-cell edit loop, the per-architecture run, stored results and the
warm/warm-report/warm-one subcommands). Used by reloc-grid/warm.py and
coff-grid/coff_warm.py, which supply the cells, edits, link commands and
runs. See reloc-grid/README.md (Warm mode).
"""

import collections
import concurrent.futures as cf
import fnmatch
import heapq
import json
import os
import random
import re
import shutil
import subprocess
import time
import tomllib

# --stats lines (phase timings and fast-path notes) are not diagnostics.
STATS_LINE = re.compile(r"^bald: +(?:[\w-]+: +[\d.]+ ms|fast relink declined|"
                        r"(?:incremental )?patch declined"
                        r"|debug COMDAT twin map|total)")


def strip_stats(err):
    return "\n".join(x for x in err.splitlines() if not STATS_LINE.match(x))


def fast_path(err):
    """(path, reason) of a --stats link: null, patch (ELF/PE in-place),
    replace (PE re-placing patch) or full, and why a fast path was declined."""
    why = ""
    m = re.search(r"^bald: (?:fast relink|(?:incremental )?patch) declined: (.*)$", err, re.M)
    if m:
        why = m.group(1).strip()
    if re.search(r"^bald: +null-link:", err, re.M):
        return "null", why
    if re.search(r"^bald: +pe-replace:", err, re.M):
        return "replace", why
    if re.search(r"^bald: +(?:patch-link|pe-patch-image):", err, re.M):
        return "patch", why
    return "full", why


def short_reason(why):
    """A decline reason with paths, names and numbers removed (for tallies)."""
    s = re.sub(r"`[^`]*`|'[^']*'|\"[^\"]*\"", "<x>", why)
    s = re.sub(r"/\S+", "<path>", s)
    s = re.sub(r"0x[0-9a-f]+|\b\d+\b", "N", s)
    return s[:90]


def sample(cells, features, limit, seed=0):
    """Greedy maximum coverage: the order in which to run cells so that each
    prefix covers as many distinct features (features(cell) -> iterable of
    hashable tokens) as possible. Lazy greedy over a heap; ties broken by a
    seeded shuffle, so the sample is reproducible."""
    rng = random.Random(seed)
    order = list(range(len(cells)))
    rng.shuffle(order)
    feats = [frozenset(features(cells[i])) for i in range(len(cells))]
    covered = set()
    heap = [(-len(feats[i]), k, i) for k, i in enumerate(order)]
    heapq.heapify(heap)
    picked = []
    while heap and len(picked) < limit:
        neg, k, i = heapq.heappop(heap)
        gain = len(feats[i] - covered)
        if heap and gain < -heap[0][0]:
            heapq.heappush(heap, (-gain, k, i))
            continue
        picked.append(cells[i])
        covered |= feats[i]
    return picked


def coverage(cells, keys):
    """{key: number of distinct values} over the sampled cells."""
    return {k: len({f(c) for c in cells}) for k, f in keys.items()}


def divergence(seed, warm, cold, equal, wrun, crun):
    """The divergence kind of one seed/warm/cold triple, or None.

    seed, warm, cold: "OK", "REFUSE" or "PANIC" (the link alone); equal:
    whether the warm and cold outputs are byte-identical (None when one did
    not link); wrun, crun: the run outcomes (grid outcome strings)."""
    if "PANIC" in (seed, warm, cold):
        return "panic"
    if warm == "REFUSE" and cold == "OK":
        return "warm_refuses"
    if warm == "OK" and cold == "REFUSE":
        return "warm_accepts"
    if warm != "OK":
        return None
    kinds = []
    if not equal:
        kinds.append("bytes")
    if wrun != crun:
        kinds.append("run")
    return "+".join(kinds) or None


def load_rules(path):
    if not os.path.exists(path):
        return []
    with open(path, "rb") as f:
        rules = tomllib.load(f).get("rule", [])
    for r in rules:
        for k in ("id", "class", "reason", "ref"):
            if k not in r:
                raise SystemExit(f"{path}: rule {r.get('id', '?')} lacks {k}")
    return rules


def _globs(v):
    return v if isinstance(v, list) else [v]


def _match(value, pats):
    s = str(value)
    pos = [p for p in _globs(pats) if not str(p).startswith("!")]
    neg = [str(p)[1:] for p in _globs(pats) if str(p).startswith("!")]
    if any(fnmatch.fnmatchcase(s, p) for p in neg):
        return False
    return not pos or any(fnmatch.fnmatchcase(s, str(p)) for p in pos)


REGEX_KEYS = ("diff", "msg")


def rule_matches(rule, d):
    for k, v in rule.items():
        if k in ("id", "class", "reason", "ref", "repro"):
            continue
        if k in REGEX_KEYS:
            if not re.search(v, d.get(k) or ""):
                return False
        elif not _match(d.get(k, ""), v):
            return False
    return True


def classify(divs, rules):
    hits = collections.Counter()
    for d in divs:
        d["rule"] = next((r for r in rules if rule_matches(r, d)), None)
        if d["rule"]:
            hits[d["rule"]["id"]] += 1
    return hits


def stem(msg):
    s = re.sub(r"`[^`']*'|`[^`]*`|'[^']*'|\"[^\"]*\"", "<x>", msg or "")
    s = re.sub(r"/\S+", "<path>", s)
    s = re.sub(r"0x[0-9a-f]+|\b\d+\b", "N", s)
    return s[:120]


def signature(d):
    detail = d.get("diff") or stem(d.get("msg"))
    return "|".join(str(d.get(k, "")) for k in ("arch", "kind", "edit", "mode", "personality",
                                                 "path")) + "|" + detail


def report(recs, arches, divs_of, rules, metas, verbose=False):
    """Text report. recs: stored cell records; divs_of(rec) -> divergence
    dicts (arch, kind, edit, mode, personality, path, out, type, sym, ...)."""
    out = []
    divs = [d for r in recs for d in divs_of(r)]
    hits = classify(divs, rules)
    out.append("# Warm-versus-cold relinks\n")
    for arch in arches:
        rs = [r for r in recs if r["arch"] == arch]
        if not rs:
            continue
        rl = [x for r in rs for x in r.get("relinks", [])]
        paths = collections.Counter(x["path"] for x in rl)
        ds = [d for d in divs if d["arch"] == arch]
        cls = collections.Counter(d["rule"]["class"] if d["rule"] else "UNTRIAGED" for d in ds)
        kinds = collections.Counter(d["kind"] for d in ds)
        sigs = {signature(d) for d in ds}
        open_ = {signature(d) for d in ds if not d["rule"] or d["rule"]["class"] == "bug"}
        m = metas.get(arch, {})
        out.append(f"{arch}: {len(rs)} cells, {len(rl)} relinks"
                   f" ({m.get('seconds', '?')} s on {m.get('jobs', '?')} jobs);"
                   " warm paths " + ", ".join(f"{k}={v}" for k, v in sorted(paths.items())))
        out.append(f"  divergences {len(ds)} in {len({d['cell'] for d in ds})} cells: "
                   + (", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "none")
                   + "; by class " + (", ".join(f"{k}={v}" for k, v in sorted(cls.items()))
                                      or "-"))
        out.append(f"  signatures {len(sigs)}, open (UNTRIAGED + bug) {len(open_)}")
        by = collections.Counter((x["e"], x["path"]) for x in rl)
        edits = sorted({x["e"] for x in rl})
        out.append("  per edit (null/patch/replace/full): " + "; ".join(
            f"{e} {by[(e, 'null')]}/{by[(e, 'patch')]}/{by[(e, 'replace')]}/{by[(e, 'full')]}"
            for e in edits))
        na = collections.Counter(n for r in rs for n in r.get("na", []))
        if na:
            out.append("  edits not applicable: " + ", ".join(f"{k}={v}"
                                                              for k, v in sorted(na.items())))
        if m.get("coverage"):
            out.append("  sample covers " + ", ".join(f"{k} {v}/{m.get('universe', {}).get(k, '?')}"
                                                     for k, v in m["coverage"].items()))
    out.append("")
    clusters = collections.defaultdict(list)
    for d in divs:
        clusters[signature(d)].append(d)

    def rank(item):
        d = item[1][0]
        c = d["rule"]["class"] if d["rule"] else "UNTRIAGED"
        return ({"UNTRIAGED": 0, "bug": 1}.get(c, 2), c, item[0])

    out.append("## Clusters\n")
    for sig, ds in sorted(clusters.items(), key=rank):
        r = ds[0]["rule"]
        c = f"{r['class']} {r['id']}" if r else "UNTRIAGED"
        spans = {k: sorted({str(d.get(k)) for d in ds}) for k in ("out", "type", "sym")}
        out.append(f"[{c}] {sig}  ({len(ds)} relinks, {len({d['cell'] for d in ds})} cells)")
        out.append("    " + "; ".join(f"{k}: {' '.join(v[:12])}{' …' if len(v) > 12 else ''}"
                                      for k, v in spans.items()))
        for d in ds[: 3 if verbose else 1]:
            out.append(f"    e.g. {d['cell']} {d['edit']}/{d['mode']}/{d['personality']}:"
                       f" warm {d.get('warm')} cold {d.get('cold')}"
                       + (f" why {d['why']}" if d.get("why") else ""))
    stale = [r["id"] for r in rules if not hits[r["id"]]]
    if stale:
        out.append("\nrules that matched nothing: " + ", ".join(stale))
    return "\n".join(out) + "\n"


# The driver shared by both grids' warm modes.


def base_env(cache):
    """The environment of a link: C locale; BALD_CACHE=0 unless cached."""
    e = dict(os.environ, LC_ALL="C")
    e.pop("BALD_CACHE", None)
    if not cache:
        e["BALD_CACHE"] = "0"
    return e


def sh(cmd, cwd, cache, env=None, timeout=60):
    """(exit code, stderr) of a link; -999 on timeout."""
    e = dict(base_env(cache), **(env or {}))
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           env=e, errors="replace")
        return p.returncode, p.stderr
    except subprocess.TimeoutExpired:
        return -999, "TIMEOUT"


def put(src, dst):
    """Rewrites dst in place (same inode, new size and times), as an
    assembler writes its output."""
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "r+b" if os.path.exists(dst) else "wb") as f:
        f.write(data)
        f.truncate()


def pick(spec, known, what):
    if not spec or spec == "all":
        return list(known)
    names = spec.split(",")
    for n in names:
        if n not in known:
            raise SystemExit(f"unknown {what} {n}; known: {', '.join(known)}")
    return names


def results_path(results, arch, ext="jsonl"):
    return os.path.join(results, f"{arch}.warm.{ext}")


def relink_record(edit, mode, lname, path, why, states, errs, products, diff, run_warm,
                  run_cold, first_line):
    """The stored record of one relink, from its links' states
    (seed, warm, cold: "OK", "REFUSE" or "PANIC") and stripped stderr
    (seed, warm, cold), the warm and cold products (paths), diff(wb, cb)
    naming the differing parts of two outputs, and run_warm()/run_cold()
    giving each product's run outcome. The cold output is run only when
    the bytes differ (or the warm one did not run)."""
    seed, warm, cold = states
    err, werr, cerr = errs
    r = dict(e=edit, m=mode, p=lname, path=path)
    if seed != "OK":
        r["seed"] = seed
    if why:
        r["why"] = why
    equal = None
    if warm == "OK" and cold == "OK":
        wb, cb = open(products[0], "rb").read(), open(products[1], "rb").read()
        equal = wb == cb
        if not equal:
            r["diff"] = diff(wb, cb)
    wrun = crun = None
    if warm == "OK":
        wrun = run_warm()
    if cold == "OK" and (not equal or wrun is None):
        crun = run_cold()
    elif equal:
        crun = wrun
    kind = divergence(seed, warm, cold, equal, wrun, crun)
    r["run"] = wrun
    if kind:
        r.update(kind=kind, seed=seed, warm=warm if warm != "OK" else wrun,
                 cold=cold if cold != "OK" else crun,
                 msg=first_line(werr if warm != "OK" else cerr) if warm != cold else "")
        if seed == "PANIC":
            r["msg"] = "seed: " + first_line(err)
        elif "PANIC" in (warm, cold):
            r["msg"] = next((x for x in (werr + cerr).splitlines() if "panicked" in x),
                            first_line(werr or cerr))[:300]
    return r


def relink_edits(rec, root, base, edits, modes, pers, keep, build, edit_state, changed_files,
                 relink):
    """Fills cell record rec: builds the base state in root/base, then for
    each edit its state (edit_state(edit) -> (state or None, why); None:
    not applicable), built in root/edit-<edit> when it changes inputs, and
    one relink(state, edit, mode, personality, edit_dir) per mode and
    personality. build(state, dir, prev=None) -> (ok, error)."""
    ok, e = build(base, os.path.join(root, "base"))
    if not ok:
        rec["asm_error"] = e
        shutil.rmtree(root, ignore_errors=True)
        return rec
    for edit in edits:
        st, _ = edit_state(edit)
        if st is None:
            rec["na"].append(edit)
            continue
        edir = os.path.join(root, "edit-" + edit)
        if changed_files(st, base):
            shutil.copytree(os.path.join(root, "base"), edir, dirs_exist_ok=True)
            ok, e = build(st, edir, base)
            if not ok:
                rec["na"].append(edit)
                rec.setdefault("edit_errors", {})[edit] = e
                continue
        for mode in modes:
            for lname in pers:
                rec["relinks"].append(relink(st, edit, mode, lname, edir))
        if not keep:
            shutil.rmtree(edir, ignore_errors=True)
    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    return rec


def run_arch(ctx, arch, allc, cells, features, axes, do_cell, args, meta, edits, modes, pers,
             results):
    """Runs the sampled cells of one architecture (do_cell(ctx, cell, edits,
    modes, pers, keep) -> record) under the time budget and stores the
    records and their meta (coverage over axes) under results."""
    order = sample(cells, features, args.sample or len(cells), args.seed)
    ctx.build_common()
    shutil.rmtree(ctx.work, ignore_errors=True)
    os.makedirs(ctx.work)
    t0 = time.time()
    done = []

    def one(c):
        if args.budget and time.time() - t0 > args.budget:
            return None
        return do_cell(ctx, c, edits, modes, pers, args.keep)

    with cf.ThreadPoolExecutor(args.jobs) as ex:
        for rec in ex.map(one, order):
            if rec is None:
                continue
            done.append(rec)
            if len(done) % 25 == 0:
                nd = sum(1 for r in done for x in r["relinks"] if x.get("kind"))
                print(f"{arch}: {len(done)} cells {time.time() - t0:.0f}s,"
                      f" {nd} divergences", flush=True)
    el = time.time() - t0
    path = results_path(results, arch)
    with open(path + ".tmp", "w") as f:
        for rec in done:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    os.replace(path + ".tmp", path)
    ids = {r["id"] for r in done}
    sampled = [c for c in cells if c["id"] in ids]
    m = dict(meta, arch=arch, cells=len(done), universe_cells=len(allc),
             seconds=round(el), jobs=args.jobs, budget=args.budget, seed=args.seed,
             filter=args.filter, edits=edits, modes=modes, personalities=pers,
             relinks=sum(len(r["relinks"]) for r in done),
             coverage=coverage(sampled, axes),
             universe=coverage(allc, axes))
    with open(results_path(results, arch, "meta.json"), "w") as f:
        json.dump(m, f, indent=1)
    print(f"{arch}: {len(done)} cells, {m['relinks']} relinks in {el:.0f}s")
    if not args.keep:
        shutil.rmtree(ctx.work, ignore_errors=True)


def divergences(rec):
    out = []
    for x in rec.get("relinks", []):
        if not x.get("kind"):
            continue
        out.append(dict(arch=rec["arch"], cell=rec["id"], out=rec["out"], fam=rec["fam"],
                        type=rec["type"], sym=rec["sym"], kind=x["kind"], edit=x["e"],
                        mode=x["m"], personality=x["p"].replace("bald_", ""), path=x["path"],
                        why=x.get("why", ""), diff=x.get("diff", ""), msg=x.get("msg", ""),
                        warm=x.get("warm"), cold=x.get("cold")))
    return out


def write_report(args, names, results, rules_path):
    """The warm-report subcommand: re-triages the stored records of names
    against the rules, writes results/report-warm.txt, prints its summary."""
    recs, metas = [], {}
    for arch in names:
        p = results_path(results, arch)
        if os.path.exists(p):
            recs += [json.loads(x) for x in open(p)]
            mp = results_path(results, arch, "meta.json")
            if os.path.exists(mp):
                metas[arch] = json.load(open(mp))
    if not recs:
        raise SystemExit(f"no warm results under {results}")
    rules = load_rules(rules_path)
    text = report(recs, names, divergences, rules, metas, verbose=getattr(args, "verbose", False))
    why = collections.Counter((x["p"], x["m"], short_reason(x.get("why", "")))
                              for r in recs for x in r["relinks"] if x["path"] == "full")
    text += "\n## Full-link reasons (personality, mode, reason)\n\n" + "".join(
        f"{n:6d} {p} {m} {w}\n" for (p, m, w), n in why.most_common(40))
    path = os.path.join(results, "report-warm.txt")
    with open(path, "w") as f:
        f.write(text)
    print(text.split("\n## ")[0])
    print(f"full report: {path}")
    if getattr(args, "fail_on_untriaged", False) and "UNTRIAGED" in text.split("## Full")[0]:
        raise SystemExit("untriaged warm divergences: see the report above")


def show_one(rec, work, cell_id):
    """Prints a warm-one record: its relinks, the edits that did not apply."""
    for x in rec["relinks"]:
        print(json.dumps(x))
    if rec.get("na"):
        print("not applicable:", ", ".join(rec["na"]), rec.get("edit_errors", ""))
    print("kept in", os.path.join(work, cell_id))


def add_parsers(sp, handlers, script, arch=None, modes="all", personalities="all",
                sample_help=None, budget_help=None):
    """The warm, warm-report and warm-one subcommands; handlers: their
    functions, in that order. Returns {name: function}."""
    w = sp.add_parser("warm", help=f"warm-versus-cold incremental relinks ({script})")
    w.add_argument("--arch", default=arch)
    w.add_argument("--jobs", type=int, default=os.cpu_count())
    w.add_argument("--filter")
    w.add_argument("--sample", type=int, default=0, help=sample_help)
    w.add_argument("--budget", type=int, default=900, help=budget_help)
    w.add_argument("--seed", type=int, default=0)
    w.add_argument("--edits", default="all")
    w.add_argument("--modes", default=modes)
    w.add_argument("--personalities", default=personalities)
    w.add_argument("--keep", action="store_true")
    w.add_argument("--fail-on-untriaged", action="store_true")
    w.add_argument("-v", "--verbose", action="store_true")
    wr = sp.add_parser("warm-report")
    wr.add_argument("--arch", default=arch)
    wr.add_argument("-v", "--verbose", action="store_true")
    wr.add_argument("--fail-on-untriaged", action="store_true")
    wo = sp.add_parser("warm-one")
    wo.add_argument("id")
    wo.add_argument("--edits", default="all")
    wo.add_argument("--modes", default=modes)
    wo.add_argument("--personalities", default=personalities)
    return dict(zip(("warm", "warm-report", "warm-one"), handlers))
