"""Triage of grid results: per-personality mismatches, classified by the
rules in known-differences.toml and clustered by signature.

A mismatch is one bald personality disagreeing with its reference in one
cell. Its kind is `run` (link/run outcome), `shape` (dynamic records of an
accepted link, see elfshape.py), `selfcheck` (no reference: the value
differs from the expected one) or `panic`.
"""

import fnmatch
import os
import re
import tomllib
from collections import Counter, defaultdict

import elfshape
import options

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = os.environ.get("RELOC_GRID_RULES", os.path.join(HERE, "known-differences.toml"))
CLASSES = ["bug", "backlog", "documented", "reference-bug", "version", "equivalent", "harness"]
FIELDS = ("arch", "kind", "type", "sym", "out", "place", "personality", "addend", "fam", "opt",
          "ipos", "bound")


def sig(o, exp):
    if o.startswith("RUN:"):
        v = o[4:]
        if exp and v == exp:
            return "ok"
        if v.startswith(("SIG", "TIMEOUT")):
            return v
        if v == "LINKED":
            return "linked"
        if v.startswith("EXIT"):
            return v.split(":")[0]
        return "val"
    return {"REFUSE": "ref", "FINAL_REFUSE": "fref", "PANIC": "panic"}.get(o, o)


def stem(msg):
    """An error line without paths, symbols, numbers and quoted names."""
    m = re.sub(r"^\S*?(ld|lld|ld\.lld|bald)[^:]*:\s*", "", msg or "")
    m = re.sub(r"(/[^\s:]+)+", "<path>", m)
    m = re.sub(r"[`'\"][^`'\"]*[`'\"]", "<q>", m)
    m = re.sub(r"0x[0-9a-fA-F]+|\b\d+\b", "<n>", m)
    m = re.sub(r"\(\.\w[\w.]*\+<n>\)", "(<sec>)", m)
    return m[:120]


def addend_class(a):
    if a == 0:
        return "zero"
    if abs(a) <= 64:
        return "small"
    return "extreme"


def mismatches(rec, oracle_of):
    """Yields mismatch dicts for one result record."""
    v = rec["verdict"]
    if not rec.get("res"):
        if v.startswith("harness"):
            yield dict(rec, kind="harness", personality="-", ref_sig="-", bald_sig="asm_error",
                       msgs={"bald": rec.get("asm_error", "")}, opt=rec.get("opt", "none"),
                       ipos=rec.get("ipos", 0))
        return
    res, exp = rec["res"], rec["expected"]
    out = {k: res[k][0] for k in res}
    msgs = {k: res[k][1] for k in res}
    sigs = {k: sig(out[k], exp) for k in out}
    how = oracle_of(rec)
    base = dict(rec, gnu=sigs["gnu"], lld=sigs["lld"], msgs=msgs)
    base.setdefault("opt", "none")
    base.setdefault("ipos", 0)
    base["bound"] = options.bound(rec)
    base.pop("res", None)
    base.pop("shape", None)
    pairs = []
    if how == "none":
        if v == "cand_selfcheck":
            for p, b in (("ld", "bald_ld"), ("lld", "bald_lld")):
                if out[b].startswith("RUN:") and exp and out[b] != "RUN:" + exp:
                    pairs.append(("selfcheck", p, "expected", "ok", sigs[b]))
    elif v == "panic" or v.startswith("cand"):
        refs = references(out["gnu"], out["lld"], how)
        for p, b in (("ld", "bald_ld"), ("lld", "bald_lld")):
            r, accepted = refs[p]
            if out[b] == "PANIC":
                pairs.append(("panic", p, r, sigs[r], "panic"))
            elif out[b] not in accepted:
                pairs.append(("run", p, r, sigs[r], sigs[b]))
    for kind, p, r, rs, bs in pairs:
        yield dict(base, kind=kind, personality=p, ref=r, ref_sig=rs, bald_sig=bs,
                   bald_msg=msgs.get("bald_" + p, ""), ref_msg=msgs.get(r, ""))
    if rec.get("shape_verdict") == "shape_cand":
        sh = rec["shape"]
        refs = references(sh["gnu"], sh["lld"], "both" if how == "none" else how)
        for p, b in (("ld", "bald_ld"), ("lld", "bald_lld")):
            r, accepted = refs[p]
            if sh[b] not in accepted:
                yield dict(base, kind="shape", personality=p, ref=r, ref_sig=sigs[r],
                           bald_sig=sigs[b], shape_diff=elfshape.diff(sh[r], sh[b]),
                           ref_shape=sh[r], bald_shape=sh[b], bald_msg="", ref_msg="")


def load_rules(path=None):
    """The rules of path (default RULES), each checked for a known class
    and its id, reason and ref."""
    path = path or RULES
    with open(path, "rb") as f:
        data = tomllib.load(f)
    rules = data.get("rule", [])
    for r in rules:
        if r.get("class") not in CLASSES:
            raise SystemExit(f"{path}: rule {r.get('id')}: class must be one of {CLASSES}")
        for k in ("id", "reason", "ref"):
            if k not in r:
                raise SystemExit(f"{path}: rule {r.get('id')}: missing {k}")
    return rules


def _globs(v):
    return [v] if isinstance(v, (str, int)) else list(v)


def _match_any(value, pats):
    neg = [p[1:] for p in pats if isinstance(p, str) and p.startswith("!")]
    pos = [p for p in pats if not (isinstance(p, str) and p.startswith("!"))]
    s = str(value)
    if any(fnmatch.fnmatchcase(s, p) for p in neg):
        return False
    return not pos or any(fnmatch.fnmatchcase(s, str(p)) for p in pos)


# Outcome-signature keys of a mismatch, and (rule key, linker whose message
# it matches; None: the mismatch's own key) for the message regexes.
SIG_KEYS = ("gnu", "lld", "ref_sig", "bald_sig")
MSG_KEYS = (("gnu_msg", "gnu"), ("lld_msg", "lld"), ("bald_msg", None), ("ref_msg", None))


def rule_matches(rule, m, fields=FIELDS, sig_keys=SIG_KEYS, msg_keys=MSG_KEYS):
    """Whether rule matches mismatch m: its kind (default run), every glob
    key of fields (type: rtype or form; addend: class or value), the
    outcome signatures, the message, shape_diff and expected regexes."""
    kind = rule.get("kind", "run")
    if not _match_any(m["kind"], _globs(kind)):
        return False
    for f in fields:
        if f in ("kind",) or f not in rule:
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
    for f in sig_keys:
        if f in rule and not _match_any(m.get(f, ""), _globs(rule[f])):
            return False
    for f, key in msg_keys:
        if f in rule:
            text = m.get(f) if key is None else m["msgs"].get(key, "")
            if not re.search(rule[f], text or ""):
                return False
    if "shape_diff" in rule and not re.search(rule["shape_diff"], m.get("shape_diff", "")):
        return False
    if "expected" in rule and (m.get("expected") is None) != (rule["expected"] == "none"):
        return False
    return True


def classify(ms, rules, twins=()):
    """twins: mismatches of a twin architecture (ppc64le for ppc64) whose
    outputs ran; a mismatch no rule explains takes its twin cell's rule."""
    for m in ms:
        m["rule"] = next((r for r in rules if rule_matches(r, m)), None)
    by_cell = {}
    for t in twins:
        by_cell.setdefault((t["id"].split("-", 1)[1], t["personality"], t["kind"]), t)
    for m in ms:
        if m["rule"] is None and m["arch"] in TWIN:
            t = by_cell.get((m["id"].split("-", 1)[1], m["personality"], m["kind"]))
            if t is not None and t.get("rule"):
                r = t["rule"]
                m["rule"] = dict(r, id=f"{TWIN[m['arch']]}:{r['id']}",
                                 reason="as the little-endian twin cell: " + r["reason"])
        # The later twins (no cell of the same id, say an RV32 extreme
        # addend) also take the twin architecture's own rules.
        if m["rule"] is None and m["arch"] in TWIN_RULES:
            twin = dict(m, arch=TWIN[m["arch"]])
            r = next((r for r in rules if rule_matches(r, twin)), None)
            if r is not None:
                m["rule"] = dict(r, id=f"{TWIN[m['arch']]}:{r['id']}",
                                 reason=f"as on {TWIN[m['arch']]}: " + r["reason"])
    return ms


# An architecture whose dynamic outputs are only linked (RUN:LINKED) borrows
# the triage of its twin's cells, which ran.
TWIN = {"ppc64": "ppc64le", "aarch64_be": "aarch64", "armeb": "arm", "riscv32": "riscv64"}
# Those that also take the twin's rules where no twin cell answers.
TWIN_RULES = {"aarch64_be", "armeb", "riscv32"}


def signature(m):
    t = m.get("form", m["rtype"])
    s = [m["arch"], m["kind"], t, m["personality"], f"{m['ref_sig']}->{m['bald_sig']}"]
    if m.get("opt", "none") != "none":
        s.insert(3, m["opt"] + ("+ipos" if m.get("ipos") else ""))
    return tuple(s + signature_detail(m))


def signature_detail(m):
    """The signature's last part: the shape difference, or the stem of the
    refusing side's error line."""
    if m["kind"] == "shape":
        return [m["shape_diff"]]
    if m["bald_sig"] == "ref":
        return ["bald: " + stem(m["bald_msg"])]
    if m["ref_sig"] in ("ref", "fref"):
        return ["ref: " + stem(m["ref_msg"])]
    return []


def axes(group):
    parts = []
    for f in ("sym", "out", "place"):
        vals = sorted({str(m[f]) for m in group})
        parts.append(f"{f}={'|'.join(vals)}")
    parts.append("addend=" + "|".join(sorted({addend_class(m["addend"]) for m in group})))
    return " ".join(parts)


def oracle(cell, mod):
    """How a cell is judged: both references, GNU only (LLD lacks the form),
    LLD only (GNU ld lacks it), or none (the expected value alone)."""
    form = cell.get("form", cell["rtype"])
    how = "both"
    for h, attr in (("none", "NO_ORACLE"), ("gnu", "GNU_ONLY"), ("lld", "LLD_ONLY")):
        names = getattr(mod, attr, ())
        if form in names or cell["rtype"] in names:
            how = h
            break
    # The options axis: a profile one reference lacks narrows the oracle.
    return options.combine(how, options.oracle(cell))


def references(g, l, how):
    """{personality: (reference name, accepted outcomes)} from the GNU and LLD
    outcomes. Under a one-reference oracle, refusing like the reference that
    lacks the form is also accepted."""
    if how == "gnu":
        return {"ld": ("gnu", {g}), "lld": ("gnu", {g} | ({l} if l == "REFUSE" else set()))}
    if how == "lld":
        return {"ld": ("lld", {l} | ({g} if g == "REFUSE" else set())), "lld": ("lld", {l})}
    if g == l:
        return {"ld": ("gnu", {g}), "lld": ("gnu", {g})}
    return {"ld": ("gnu", {g}), "lld": ("lld", {l})}


def oracle_function():
    import importlib
    return lambda rec: oracle(rec, importlib.import_module(f"cells_{rec['arch']}"))


def report(recs, arches, verbose=False, twin_recs=(), opts=False):
    rules = load_rules()
    of = oracle_function()
    ms = [m for r in recs for m in mismatches(r, of)]
    twin_arches = set(TWIN.values())
    twins = classify([m for r in twin_recs for m in mismatches(r, of)]
                     + [m for m in ms if m["arch"] in twin_arches], rules)
    ms = classify(ms, rules, twins)
    out = []
    w = out.append
    w("# Relocation grid report\n")
    for arch in arches:
        rs = [r for r in recs if r.get("arch", "x86_64") == arch]
        if not rs:
            continue
        cnt = Counter(r["verdict"] for r in rs)
        shp = Counter(r.get("shape_verdict", "-") for r in rs)
        am = [m for m in ms if m["arch"] == arch]
        cells_with = len({m["id"] for m in am})
        open_ = [m for m in am if m["rule"] is None or m["rule"]["class"] == "bug"]
        w(f"{arch}: {len(rs)} cells; run verdicts: "
          + ", ".join(f"{k}={v}" for k, v in sorted(cnt.items(), key=lambda kv: -kv[1])))
        w("  shape verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(shp.items())))
        w(f"  mismatches: {len(am)} in {cells_with} cells; by kind "
          + str(dict(Counter(m["kind"] for m in am))))
        by_class = Counter(m["rule"]["class"] if m["rule"] else "UNTRIAGED" for m in am)
        w("  by class: " + ", ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
        sigs = {signature(m) for m in open_}
        w(f"  open (untriaged + bug): {len(open_)} mismatches, {len(sigs)} signatures")
        if opts:
            for o in sorted({r.get("opt", "none") for r in rs}):
                ro = [r for r in rs if r.get("opt", "none") == o]
                mo = [m for m in am if m.get("opt", "none") == o]
                oo = [m for m in mo if m["rule"] is None or m["rule"]["class"] == "bug"]
                w(f"    {o}: {len(ro)} cells, {sum(1 for r in ro if r.get('ipos'))} +ipos; "
                  f"agree_run={sum(1 for r in ro if r['verdict'] == 'agree_run')}; "
                  f"mismatches {len(mo)} in {len({m['id'] for m in mo})} cells; "
                  f"open {len(oo)} ({len({signature(m) for m in oo})} signatures)")
    # Option rules (an opt or ipos key) are reported stale only for an
    # options run, and the plain rules only for a plain run.
    write_clusters(w, ms, rules, arches, verbose, signature,
                   lambda ex: f"gnu={ex.get('gnu', '-')} lld={ex.get('lld', '-')}",
                   lambda r: opts == ("opt" in r or "ipos" in r))
    return "\n".join(out) + "\n"


def write_clusters(w, ms, rules, arches, verbose, signature, outcomes, in_scope=lambda r: True):
    """The report's rule list and clusters: the rules in this run's scope
    (in_scope(rule), and an arch among arches) that matched nothing, then
    the classified mismatches ms grouped by rule (untriaged first, then
    bugs) and clustered by signature, each cluster with an example
    (outcomes(example): its references' outcome signatures)."""
    hits = Counter(m["rule"]["id"] for m in ms if m["rule"])
    stale = [r["id"] for r in rules
             if not hits[r["id"]] and any(_match_any(a, _globs(r.get("arch", "*")))
                                          for a in arches)
             and in_scope(r)]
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
            w(f"         e.g. {ex['id']}  {outcomes(ex)}")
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
