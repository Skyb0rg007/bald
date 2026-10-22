"""Triage of PE/COFF grid results: per-personality mismatches, classified by
the rules in known-differences.toml and clustered by signature. The outcome
signatures, error-line stems, addend classes and rule glob matching are the
ELF grid's (scripts/reloc-grid/triage.py, loaded here unchanged).

Personalities: `link` (bald as lld-link, judged against LLD's lld-link),
`ld` (bald as MinGW GNU ld) and `lld` (bald as ld.lld's MinGW driver), the
last two judged by the ELF grid's rule against GNU ld and LLD's MinGW driver.
"""

import importlib.util
import os
import re
import sys
import tomllib
from collections import Counter, defaultdict

import coff_config
import peshape

sys.path.insert(1, coff_config.RELOC_GRID)  # for its `import elfshape`
_spec = importlib.util.spec_from_file_location(
    "rg_triage", os.path.join(coff_config.RELOC_GRID, "triage.py"))
rg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rg)
sig, stem, addend_class = rg.sig, rg.stem, rg.addend_class
_globs, _match_any = rg._globs, rg._match_any

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.environ.get("COFF_GRID_RULES", os.path.join(HERE, "known-differences.toml"))
CLASSES = rg.CLASSES
FIELDS = ("arch", "type", "sym", "out", "place", "personality", "addend", "fam", "driver")
# personality -> (family, bald linker)
PERSONALITIES = {"link": ("link", "bald_link"), "ld": ("mingw", "bald_ld"),
                 "lld": ("mingw", "bald_lld")}
REF_SIG_KEYS = {"link": "lld_link", "gnu": "gnu", "lld": "lld_mingw"}


def references(res, fam, get):
    """{personality: (reference linker, accepted outcomes)}."""
    if fam == "link":
        return {"link": ("lld_link", {get("lld_link")})}
    if "gnu" not in res:  # ARM64: LLD's MinGW driver is the only reference
        return {"ld": ("lld_mingw", {get("lld_mingw")}), "lld": ("lld_mingw", {get("lld_mingw")})}
    g, l = get("gnu"), get("lld_mingw")
    if g == l:
        return {"ld": ("gnu", {g}), "lld": ("gnu", {g})}
    return {"ld": ("gnu", {g}), "lld": ("lld_mingw", {l})}


def mismatches(rec):
    if not rec.get("res"):
        yield dict(rec, kind="harness", personality="-", driver="-", ref_sig="-",
                   bald_sig="asm_error", msgs={"bald": rec.get("asm_error", "")})
        return
    res, exp = rec["res"], rec["expected"]
    out = {k: res[k][0] for k in res}
    msgs = {k: res[k][1] for k in res}
    sigs = {k: sig(out[k], exp) for k in out}
    base = dict(rec, gnu=sigs.get("gnu", "-"), lld=sigs["lld_mingw"], link=sigs["lld_link"],
                msgs=msgs)
    base.pop("res", None)
    base.pop("shape", None)
    for p, (fam, b) in PERSONALITIES.items():
        r, accepted = references(res, fam, lambda n: out[n])[p]
        if out[b] == "PANIC":
            kind = "panic"
        elif out[b] not in accepted:
            kind = "run"
        else:
            kind = None
        if kind:
            yield dict(base, kind=kind, personality=p, driver=fam, ref=r, ref_sig=sigs[r],
                       bald_sig=sigs[b], bald_msg=msgs.get(b, ""), ref_msg=msgs.get(r, ""))
        if rec.get("shape_verdict", {}).get(fam) == "shape_cand":
            sh = rec["shape"]
            r, accepted = references(res, fam, lambda n: sh[n])[p]
            if sh[b] not in accepted:
                yield dict(base, kind="shape", personality=p, driver=fam, ref=r,
                           ref_sig=sigs[r], bald_sig=sigs[b],
                           shape_diff=peshape.diff(sh[r], sh[b]), ref_shape=sh[r],
                           bald_shape=sh[b], bald_msg="", ref_msg="")


def load_rules():
    with open(RULES, "rb") as f:
        data = tomllib.load(f)
    rules = data.get("rule", [])
    for r in rules:
        if r.get("class") not in CLASSES:
            raise SystemExit(f"{RULES}: rule {r.get('id')}: class must be one of {CLASSES}")
        for k in ("id", "reason", "ref"):
            if k not in r:
                raise SystemExit(f"{RULES}: rule {r.get('id')}: missing {k}")
    return rules


def rule_matches(rule, m):
    if not _match_any(m["kind"], _globs(rule.get("kind", "run"))):
        return False
    for f in FIELDS:
        if f not in rule:
            continue
        pats = _globs(rule[f])
        if f == "type":
            if not (_match_any(m["rtype"], pats) or _match_any(m.get("form", ""), pats)):
                return False
        elif f == "addend":
            if not (_match_any(addend_class(m["addend"]), pats) or _match_any(m["addend"], pats)):
                return False
        elif not _match_any(m.get(f, ""), pats):
            return False
    for f in ("gnu", "lld", "link", "ref_sig", "bald_sig"):
        if f in rule and not _match_any(m.get(f, ""), _globs(rule[f])):
            return False
    for f, key in (("gnu_msg", "gnu"), ("lld_msg", "lld_mingw"), ("link_msg", "lld_link"),
                   ("bald_msg", None), ("ref_msg", None)):
        if f in rule:
            text = m.get(f) if key is None else m["msgs"].get(key, "")
            if not re.search(rule[f], text or ""):
                return False
    if "shape_diff" in rule and not re.search(rule["shape_diff"], m.get("shape_diff", "")):
        return False
    if "expected" in rule and (m.get("expected") is None) != (rule["expected"] == "none"):
        return False
    return True


def classify(ms, rules):
    for m in ms:
        m["rule"] = next((r for r in rules if rule_matches(r, m)), None)
    return ms


def signature(m):
    t = m["rtype"] if m.get("form") in (None, "data") else f"{m['rtype']}/{m['form']}"
    s = [m["arch"], m["kind"], t, m["personality"], f"{m['ref_sig']}->{m['bald_sig']}"]
    if m["kind"] == "shape":
        s.append(m["shape_diff"])
    elif m["bald_sig"] == "ref":
        s.append("bald: " + stem(m["bald_msg"]))
    elif m["ref_sig"] in ("ref", "fref"):
        s.append("ref: " + stem(m["ref_msg"]))
    return tuple(s)


def axes(group):
    parts = []
    for f in ("sym", "out", "place"):
        vals = sorted({str(m[f]) for m in group})
        parts.append(f"{f}={'|'.join(vals)}")
    parts.append("addend=" + "|".join(sorted({addend_class(m["addend"]) for m in group})))
    return " ".join(parts)


def report(recs, arches, verbose=False):
    rules = load_rules()
    ms = classify([m for r in recs for m in mismatches(r)], rules)
    out = []
    w = out.append
    w("# PE/COFF relocation grid report\n")
    for arch in arches:
        rs = [r for r in recs if r["arch"] == arch]
        if not rs:
            continue
        w(f"{arch}: {len(rs)} cells")
        for fam in ("link", "mingw"):
            cnt = Counter(r["verdict"][fam] for r in rs)
            shp = Counter(r.get("shape_verdict", {}).get(fam, "-") for r in rs)
            w(f"  {fam} run verdicts: "
              + ", ".join(f"{k}={v}" for k, v in sorted(cnt.items(), key=lambda kv: -kv[1])))
            w(f"  {fam} shape verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(shp.items())))
        am = [m for m in ms if m["arch"] == arch]
        w(f"  mismatches: {len(am)} in {len({m['id'] for m in am})} cells; by kind "
          + str(dict(Counter(m["kind"] for m in am))) + "; by personality "
          + str(dict(Counter(m["personality"] for m in am))))
        by_class = Counter(m["rule"]["class"] if m["rule"] else "UNTRIAGED" for m in am)
        w("  by class: " + ", ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
        open_ = [m for m in am if m["rule"] is None or m["rule"]["class"] == "bug"]
        w(f"  signatures: {len({signature(m) for m in am})}; open (untriaged + bug): "
          f"{len(open_)} mismatches, {len({signature(m) for m in open_})} signatures")
    hits = Counter(m["rule"]["id"] for m in ms if m["rule"])
    stale = [r["id"] for r in rules
             if not hits[r["id"]] and any(_match_any(a, _globs(r.get("arch", "*")))
                                          for a in arches)]
    if stale:
        w("rules that matched nothing (fixed, or out of this run's scope): " + ", ".join(stale))
    w("")
    groups = defaultdict(list)
    for m in ms:
        key = (m["rule"]["class"] + " " + m["rule"]["id"]) if m["rule"] else "UNTRIAGED"
        groups[key].append(m)
    order = sorted(groups, key=lambda k: (k != "UNTRIAGED", not k.startswith("bug"), k))
    for key in order:
        g = groups[key]
        rule = g[0]["rule"]
        w(f"## {key}: {len(g)} mismatches in {len({m['id'] for m in g})} cells")
        if rule:
            w(f"   {rule['reason']}  [{rule['ref']}]")
        clusters = defaultdict(list)
        for m in g:
            clusters[signature(m)].append(m)
        limit = None if (verbose or not rule) else 8
        items = sorted(clusters.items(), key=lambda kv: -len(kv[1]))
        for s, c in items[:limit]:
            ex = c[0]
            w(f"  {len(c):5}  {' | '.join(s)}")
            w(f"         {axes(c)}")
            w(f"         e.g. {ex['id']}  link={ex.get('link', '-')} gnu={ex.get('gnu', '-')} "
              f"lld={ex.get('lld', '-')} exp={ex.get('expected')}")
            if not rule or verbose:
                for k, msg in ex["msgs"].items():
                    if msg:
                        w(f"           {k}: {msg[:200]}")
                if ex["kind"] == "shape":
                    w(f"           ref  shape: {ex['ref_shape']}")
                    w(f"           bald shape: {ex['bald_shape']}")
        if limit and len(items) > limit:
            w(f"  ... {len(items) - limit} more signatures (report -v)")
        w("")
    return "\n".join(out) + "\n"
