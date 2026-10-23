"""Shared machinery of the grids' warm mode (warm-versus-cold incremental
relinks): cell sampling, the fast-path verdict bald reports under --stats,
divergence judging, rules and the report. Used by reloc-grid/warm.py and
coff-grid/warm.py. See reloc-grid/README.md (Warm mode).
"""

import collections
import fnmatch
import heapq
import os
import random
import re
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


# ---------------------------------------------------------------- sampling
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


# ---------------------------------------------------------------- judging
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


# ---------------------------------------------------------------- rules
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


# ---------------------------------------------------------------- report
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
