#!/usr/bin/env python3
"""Timing linker for re-placing-patch sessions (bench-replace-sessions.py).

Installed as `ld` in a gcc -B directory. Each link runs twice: the real link
(cached, with HIST_EXTRA appended, e.g. --incremental) and a cold one
(BALD_CACHE=0, plain) to a scratch path. For outputs matching HIST_MATCH it
logs a JSON row to HIST_LOG and, with HIST_SMOKE, runs both outputs and
compares what they print.

Environment:
  HIST_BALD     the bald binary
  HIST_LOG      JSONL log path
  HIST_COMMIT   a label for the row (the harness's step)
  HIST_EXTRA    arguments for the cached link only
  HIST_MATCH    regex on the output's basename selecting logged links
  HIST_SMOKE    JSON list of {"argv": [...], "env": {...}}; "OUT" in argv is
                the output under test, "TMP" a scratch file whose bytes are
                compared too
  HIST_ORDER    odd: link cold first
  HIST_KEEP_LOG keep the cached link's stderr in the row
  HIST_CAPTURE  dir: copy each logged link's inputs and argv under
                dir/<HIST_COMMIT>, for replay with rp.py
"""
import hashlib, json, os, re, subprocess, sys, tempfile, time

BALD = os.environ["HIST_BALD"]
LOG = os.environ.get("HIST_LOG")
args = sys.argv[1:]
out = args[args.index("-o") + 1] if "-o" in args else "a.out"
logged = bool(LOG) and re.search(os.environ.get("HIST_MATCH", "."), os.path.basename(out))


def busy(path):
    me = str(os.getpid())
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or pid == me:
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if cmd and cmd[0].endswith(b"bald") and path.encode() in cmd:
            return True
    return False


def link(argv, env, path):
    t = time.perf_counter()
    p = subprocess.run([BALD, *argv, "--stats"], env=env, stderr=subprocess.PIPE, text=True)
    wall = (time.perf_counter() - t) * 1e3
    while busy(path):  # a forked link's lingering child
        time.sleep(0.005)
    return p, wall


def route(log):
    for marker, name in (("replace-link", "replace"), ("patch-link", "patch"), ("null-link", "null")):
        if marker in log:
            return name
    return "full"


def phases(log):
    found = {}
    for m in re.finditer(r"bald: +([\w-]+): +([\d.]+) ms", log):
        found[m.group(1)] = found.get(m.group(1), 0.0) + float(m.group(2))
    return found


def smoke(binary):
    """What each smoke command prints, exits with and writes."""
    seen = []
    for spec in json.loads(os.environ.get("HIST_SMOKE", "[]")):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = os.path.join(tmp, "out")
            argv = [binary if a == "OUT" else scratch if a == "TMP" else a for a in spec["argv"]]
            env = dict(os.environ, **spec.get("env", {}))
            try:
                p = subprocess.run(argv, env=env, capture_output=True, timeout=120)
                written = open(scratch, "rb").read() if os.path.exists(scratch) else b""
                seen.append([p.returncode, p.stdout.decode(errors="replace"),
                             normalize(p.stderr.decode(errors="replace"), binary),
                             hashlib.sha256(written).hexdigest()])
            except subprocess.TimeoutExpired:
                seen.append(["timeout"])
    return seen


def normalize(text, binary):
    """Addresses, thread ids and the binary's own path differ between runs."""
    text = text.replace(binary, "BINARY")
    text = re.sub(r"thread '([^']*)' \(\d+\)", r"thread '\1'", text)
    return re.sub(r"0x[0-9a-f]{6,}", "0xADDR", text)


def capture(d):
    """Snapshot inputs without changing their identities; argv uses LIVE/<name>."""
    import shutil
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    names, new = {}, []
    for i, a in enumerate(args):
        prev = args[i - 1] if i else ""
        if a.startswith("-L") and len(a) > 2 and "/rustc" in a:
            os.makedirs(os.path.join(d, "rustcSEARCH"), exist_ok=True)
            new.append("-LLIVE/rustcSEARCH")
            continue
        if prev != "-o" and not a.startswith("-") and os.path.isfile(a) and a.endswith((".o", ".rlib", ".a")):
            if a not in names:
                names[a] = f"{len(names):04d}-{os.path.basename(a)}"
                # Adding a hard link changes the source's ctime. That makes
                # unchanged libraries look edited to the link being timed.
                shutil.copy2(a, os.path.join(d, names[a]))
            symbols = "/rustc" in a and "symbols.o" in a
            new.append(("LIVE/rustcSYMBOL/" if symbols else "LIVE/") + names[a])
            continue
        new.append("OUT" if prev == "-o" else a)
    json.dump(new, open(os.path.join(d, "argv.json"), "w"))


if logged and os.environ.get("HIST_CAPTURE"):
    capture(os.path.join(os.environ["HIST_CAPTURE"], os.environ.get("HIST_COMMIT", "x").replace(" ", "-")))

cold_out = out + ".hist-cold"
cold_args = [cold_out if a == out else a for a in args]
env = dict(os.environ)
env.pop("BALD_CACHE", None)
cold_env = dict(env, BALD_CACHE="0")
extra = os.environ.get("HIST_EXTRA", "").split()
res = {}
arms = ["cached", "cold"] if int(os.environ.get("HIST_ORDER", "0")) % 2 == 0 else ["cold", "cached"]
for arm in arms:
    if arm == "cached":
        res[arm] = link(args + extra, env, out)
    else:
        res[arm] = link(cold_args, cold_env, cold_out)
p, wall = res["cached"]
if p.returncode:
    sys.stderr.write(p.stderr)
    sys.exit(p.returncode)
if logged:
    cold, cold_wall = res["cold"]
    row = dict(
        commit=os.environ.get("HIST_COMMIT"), output=os.path.basename(out),
        route=route(p.stderr), cached_ms=wall, cold_ms=cold_wall, cold_ok=cold.returncode == 0,
        phases=phases(p.stderr), cold_phases=phases(cold.stderr),
        decline=[l.split("declined: ", 1)[1] for l in p.stderr.splitlines()
                 if re.match(r"bald: (incremental re-place|fast relink) declined: ", l)],
        not_tried=[l.split("not tried: ", 1)[1] for l in p.stderr.splitlines()
                   if l.startswith("bald: incremental re-place not tried: ")],
        replaced=next((l.split(": ", 1)[1] for l in p.stderr.splitlines()
                       if l.startswith("bald: incremental re-place: ")), None),
        size=os.path.getsize(out),
        cold_size=os.path.getsize(cold_out) if os.path.exists(cold_out) else None,
    )
    if os.environ.get("HIST_KEEP_LOG"):
        row["log"] = p.stderr
        row["argv"] = args
    if os.environ.get("HIST_SMOKE") and cold.returncode == 0:
        mine, theirs = smoke(out), smoke(cold_out)
        row["smoke_same"] = mine == theirs
        # Both outputs failing alike is a linker bug too: a signal ends it.
        row["smoke_crashed"] = any(isinstance(s[0], int) and s[0] < 0 for s in mine + theirs)
        if mine != theirs:
            row["smoke"] = [mine, theirs]
    with open(LOG, "a") as f:
        f.write(json.dumps(row) + "\n")
try:
    os.remove(cold_out)
except OSError:
    pass
