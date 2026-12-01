"""Where a linker command line writes its output.

Shared by lld_lit_shim.py, which redirects bald's output beside LLD's, and
verify-output.py, which checks the file a finished link wrote. The flavor is
the driver name: `ld.lld` (also GNU ld and bald), `lld-link`, `ld64.lld` or
`wasm-ld`.
"""

import os
import shlex


def flavor_of(argv0, args=()):
    args = list(args)
    name = os.path.basename(argv0).lower()
    if args[:1] == ["-flavor"] and len(args) > 1:
        name = {"link": "lld-link", "darwin": "ld64.lld", "wasm": "wasm-ld"}.get(args[1], name)
    if "lld-link" in name or name in ("link", "link.exe"):
        return "lld-link"
    if "ld64" in name:
        return "ld64.lld"
    if "wasm-ld" in name or "bald-wasm" in name:
        return "wasm-ld"
    for index, arg in enumerate(args):
        if arg == "--":
            break
        if arg in ("-mwasm32", "-mwasm64") or (
            arg == "-m" and args[index + 1:index + 2] in (["wasm32"], ["wasm64"])
        ):
            return "wasm-ld"
    return "ld.lld"


def expand_response(arg):
    with open(arg[1:], encoding="utf-8", errors="replace") as f:
        return shlex.split(f.read())


def find_output(flavor, args):
    """(argument index, value form) of the output path, or None."""
    for i, a in enumerate(args):
        if flavor == "lld-link":
            if a.lower().startswith(("/out:", "-out:")):
                return i, "joined:" + a[:5]
            continue
        if a in ("-o", "--output", "-output") and i + 1 < len(args):
            return i + 1, "separate"
        if a.startswith(("--output=", "-output=")):
            return i, "joined:" + a[:a.index("=") + 1]
        if a.startswith("-o") and len(a) > 2 and not a.startswith(
                ("-only", "-order", "-object_path", "-oformat", "-o=")) \
                and flavor in ("ld.lld", "wasm-ld"):
            return i, "joined:-o"
    return None


def redirect(flavor, args, side):
    """Arguments that send the output to `side`, plus the original path."""
    args = list(args)
    hit = find_output(flavor, args)
    if hit is None:
        for j, a in enumerate(args):
            if a.startswith("@") and os.path.isfile(a[1:]):
                inner = expand_response(a)
                found = find_output(flavor, inner)
                if found:
                    original, inner = _rewrite(inner, found, side)
                    rsp = side + ".rsp"
                    with open(rsp, "w") as f:
                        f.write(" ".join(shlex.quote(x) for x in inner))
                    args[j] = "@" + rsp
                    return args, original
        default = {"lld-link": None, "ld64.lld": "a.out"}.get(flavor, "a.out")
        if default is None:
            return args, None
        return args + ["-o", side], default
    return _swap(args, hit, side)


def _rewrite(args, hit, side):
    i, form = hit
    if form == "separate":
        original, args[i] = args[i], side
    else:
        prefix = form.split(":", 1)[1]
        original, args[i] = args[i][len(prefix):], prefix + side
    return original, args


def _swap(args, hit, side):
    original, args = _rewrite(args, hit, side)
    return args, original




def output_path(flavor, args, cwd):
    """The absolute path a link writes, or None when it writes no file."""
    hit = find_output(flavor, args)
    if hit is None:
        for a in args:
            if a.startswith("@") and os.path.isfile(os.path.join(cwd, a[1:])):
                inner = expand_response("@" + os.path.join(cwd, a[1:]))
                hit = find_output(flavor, inner)
                if hit:
                    args = inner
                    break
    if hit is None:
        if flavor == "lld-link":
            return None
        path = "a.out"
    else:
        i, form = hit
        path = args[i] if form == "separate" else args[i][len(form.split(":", 1)[1]):]
    if path in ("-", "/dev/null"):
        return None
    return os.path.normpath(os.path.join(cwd, path))
