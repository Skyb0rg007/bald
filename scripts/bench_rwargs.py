#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Extract a wild `run-with` capture's argv so a replay can exec the linker
directly instead of going through bash.

The capture is a shell script that execs the linker with a few hundred
arguments. Driving it via `bash run-with <linker>` costs 4.53 ms against
0.82 ms for bare bash — a fixed additive term on every sample, identical for
every linker, which compresses the ratios it is used to measure. On the
debug Rust link that is ~11% of bald's time and ~16% of wild's.
"""
import re
import shlex

EXEC_MARKERS = (
    'exec $LINKER_WRAPPER "$L"',
    'exec "${L[@]}"',
)
# Current Wild moves the arguments into response files the script expands
# before the exec: `done < "$D/at-0.txt" > "$RSP_0"`, then `@$RSP_0`.
RESPONSE_FILE = re.compile(r'done < "\$D/(at-\d+\.txt)" > "\$(RSP_\d+)"')


def unquote(token):
    """A token as the shell passes it, quotes removed."""
    if "'" not in token and '"' not in token:
        return token
    return "".join(shlex.split(token, posix=True))


def load(path):
    """Return the argument list (excluding the linker itself and -o/OUT)."""
    txt = open(path, errors="replace").read()
    for marker in EXEC_MARKERS:
        if marker in txt:
            body = txt.split(marker, 1)[1]
            break
    else:
        raise ValueError(f"{path}: unsupported wild run-with exec form")
    responses = {name: file for file, name in RESPONSE_FILE.findall(txt)}
    directory = path.rsplit("/", 1)[0]
    # Continuation lines: strip trailing backslashes, one token per line.
    args = []
    for line in body.replace("\\\n", "\n").splitlines():
        tok = line.strip()
        if not tok or tok.startswith("#"):
            continue
        if tok.startswith("@$") and tok[2:] in responses:
            with open(f"{directory}/{responses[tok[2:]]}", errors="replace") as response:
                args += [unquote(entry.strip()) for entry in response if entry.strip()]
            continue
        args.append(unquote(tok))
    return args


def argv(path, linker_cmd, out):
    """Full argv for a replay: linker, its args, output substituted."""
    d = path.rsplit("/", 1)[0]
    args = []
    skip = False
    for a in load(path):
        if skip:
            skip = False
            continue
        if a == "-o":
            skip = True
            continue
        a = a.replace("$D", d).replace("${S}", "")
        if "$OUT" in a or a in ('"$@"', "$@") or a.startswith("#"):
            continue
        args.append(a)
    return list(linker_cmd) + args + ["-o", out]
