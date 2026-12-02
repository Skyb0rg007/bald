#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Fuzz `--incremental` relinks of a real program against scratch links.

Lua 5.4 is linked once with `--incremental`; then each step edits one Lua
source file, recompiles it and relinks twice: incrementally (the cache and
fast paths enabled) and from scratch (`BALD_CACHE=0`, same flags). Both
programs run a Lua workload and must print and exit alike, and when bald
reports an in-place patch the two outputs must be byte-identical until a
re-placing patch changes their layout. Later in-place patches retain that
layout until a full link restores scratch layout.

Edits add, change, regenerate and remove definitions of `probe_N` functions
and `pdata_N` arrays that an unchanged host object reaches through weak
references (so they are found, moved and dropped under unchanged code):
growing and shrinking bodies, string constants, static helpers, BSS arrays,
TLS, pointer-initialised data and calls into other Lua objects. Constants
tweaked in place keep the shape, which exercises the in-place patch.

Usage: uv run --script scripts/fuzz-incremental-lua.py [--seed N] [--steps N]
           [--cflags "-O2 -fPIE"] [--ldflags "-pie -Wl,--incremental"]
           [--driver ld.bfd|ld.lld] [--cross aarch64|riscv64|s390x] [--lua-src DIR] [--bald PATH]

--lua-src is a Lua 5.4 source directory (lapi.c, ...). By default the
`lua-src` crate in the Cargo registry is used: `cargo fetch` a scratch crate
depending on `lua-src = "=547.0.0"` to download it. --cross compiles with
`<arch>-linux-gnu-gcc` and runs the programs under `qemu-<arch>-static -L
/usr/<arch>-linux-gnu`. Each step prints the strategy bald's `--stats`
reported, so a run shows whether the patch paths were exercised.

Exits 1 at the first disagreement, keeping the session directory.
"""

import argparse
import glob
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fuzz_probes import default_bald, require_tools, resolve_seed, time_arguments  # noqa: E402

PROBES = 24
WORKLOAD = r'''
local t = {}
for i = 1, 20000 do t[i] = string.format("%05d:%s", i, string.rep("x", i % 17)) end
table.sort(t, function(a, b) return a > b end)
local h = 0
for _, v in ipairs(t) do h = (h * 31 + #v + v:byte(1)) % 1000000007 end
local co = coroutine.wrap(function() for i = 1, 100 do coroutine.yield(i * i) end end)
local s = 0; for _ = 1, 100 do s = s + co() end
local ok, err = pcall(function() error({code = 42}) end)
local m = 0; for k in string.gmatch("the quick brown fox jumps", "%a+") do m = m + #k end
local f = 1.0; for i = 1, 50 do f = f * 1.1 + math.sin(i) end
collectgarbage()
print(h, s, ok, err.code, m, string.format("%.6f", f), #utf8.char(72, 228, 8364, 128512), math.tointeger(2^53))
'''


def host_source():
    lines = ['#include "lua.h"', '#include "lualib.h"', '#include "lauxlib.h"', "#include <stdio.h>"]
    for k in range(PROBES):
        lines.append(f"extern long probe_{k}(long) __attribute__((weak)); extern long pdata_{k}[] __attribute__((weak));")
    lines.append("int main(int argc, char **argv) { lua_State *L = luaL_newstate(); luaL_openlibs(L);")
    lines.append(' if (luaL_dofile(L, argv[1])) { printf("ERR %s\\n", lua_tostring(L, -1)); return 1; } lua_close(L);')
    for k in range(PROBES):
        lines.append(f' if (probe_{k}) printf("p{k}=%ld\\n", probe_{k}({k}));'
                     f' if (pdata_{k}) printf("d{k}=%ld\\n", pdata_{k}[0] + pdata_{k}[1]);')
    lines.append(" return 0; }")
    return "\n".join(lines) + "\n"


def find_lua():
    found = sorted(glob.glob(os.path.expanduser("~/.cargo/registry/src/*/lua-src-*/lua-5.4*")))
    if not found:
        print("skipping: no Lua 5.4 source (pass --lua-src DIR, or cargo fetch the lua-src crate; see --help)")
        sys.exit(0)
    return Path(found[-1])


class Session:
    def __init__(self, args, bald):
        self.rng = random.Random(args.seed)
        self.args = args
        self.src = args.lua_src.resolve()
        self.files = sorted(p.name for p in self.src.glob("*.c") if p.name not in ("lua.c", "luac.c"))
        self.work = args.work / f"{args.cross or 'native'}-{args.seed}"
        shutil.rmtree(self.work, ignore_errors=True)
        self.work.mkdir(parents=True)
        (self.work / args.driver).symlink_to(bald)
        self.cc = f"{args.cross}-linux-gnu-gcc" if args.cross else "gcc"
        self.qemu = f"qemu-{args.cross}-static -L /usr/{args.cross}-linux-gnu " if args.cross else ""
        self.original = {name: (self.src / name).read_text() for name in self.files}
        self.edits = {name: [] for name in self.files}
        self.owner = {}
        (self.work / "host.c").write_text(host_source())
        (self.work / "test.lua").write_text(WORKLOAD)

    def sh(self, command, **kwargs):
        return subprocess.run(command, shell=True, capture_output=True, text=True, cwd=self.work, **kwargs)

    def compile(self, name):
        text = self.original[name] + "\n" + "\n".join(block for _, block in self.edits[name])
        (self.work / name).write_text(text)
        result = self.sh(f"{self.cc} {self.args.cflags} -DLUA_USE_LINUX -I{self.src} -c {name} -o {name[:-2]}.o")
        if result.returncode:
            raise SystemExit(f"compile failed: {name}: {result.stderr[:500]}")

    def body(self, count):
        return " ".join(f"x = x * {self.rng.randint(2, 9)} + {self.rng.randint(0, 99)};" for _ in range(count))

    def block(self, k, kind):
        rng, v = self.rng, self.rng.randint(1, 1000)
        if kind == "func":
            return f"long probe_{k}(long x){{ {self.body(rng.randint(1, 30))} return (x & 0xffff) + {v}; }}"
        if kind == "funcdata":
            length = rng.randint(1, 2000)
            return (f'static const char ps{k}[] = "{"y" * length}"; static long helper{k}(long x){{ {self.body(rng.randint(1, 10))} return x; }} '
                    f"long probe_{k}(long x){{ return (helper{k}(x) & 0xff) + sizeof(ps{k}) + ps{k}[{length // 2}] + {v}; }}")
        if kind == "calls":
            return f'#include "lstring.h"\n#include "lobject.h"\nlong probe_{k}(long x){{ return luaO_ceillog2((unsigned)x * {v} + 1) + {v}; }}'
        if kind == "data":
            tail = ", ".join(str(rng.randint(0, 9)) for _ in range(rng.randint(0, 50)))
            return f"long pdata_{k}[] = {{ {v}, {rng.randint(0, 99)}, {tail} }};"
        if kind == "ptrdata":
            return f"static long pd{k}a = {v}; long *pp{k} = &pd{k}a; long probe_{k}(long x){{ return *pp{k} + x; }}"
        if kind == "tls":
            return f"static __thread long pt{k} = {v}; long probe_{k}(long x){{ return pt{k} + x; }}"
        return f"static long pz{k}[{rng.randint(1, 3000)}]; long probe_{k}(long x){{ pz{k}[0] += x; return pz{k}[0] + {v}; }}"

    def link(self, output, cache):
        env = dict(os.environ)
        if not cache:
            env["BALD_CACHE"] = "0"
        objects = " ".join(f"{name[:-2]}.o" for name in self.files) + " host.o"
        fuse = "-fuse-ld=lld" if self.args.driver == "ld.lld" else "-fuse-ld=bfd"
        stats = "-Wl,--stats" if cache else ""
        return self.sh(f"{self.cc} -B{self.work} {fuse} {self.args.ldflags} {stats} {objects} -lm -ldl -o {output}", env=env)

    def run(self, output):
        result = self.sh(f"{self.qemu}./{output} test.lua")
        return result.returncode, result.stdout

    def edit(self):
        rng, op = self.rng, self.rng.random()
        if self.owner and op < 0.2:
            k = rng.choice(sorted(self.owner))
            name, _ = self.owner.pop(k)
            self.edits[name] = [e for e in self.edits[name] if e[0] != k]
            return name, f"remove {k}"
        if self.owner and op < 0.55:
            k = rng.choice(sorted(self.owner))
            name, _ = self.owner[k]

            def tweak(match):
                return f"+ {rng.randint(1, 1000)}; }}" if match.group(1) else f"{{ {rng.randint(1, 1000)},"
            self.edits[name] = [(n, re.sub(r"\+ (\d+); \}$|(\{ )(\d+),", tweak, b, count=1)) if n == k else (n, b)
                                for n, b in self.edits[name]]
            return name, f"tweak {k}"
        if self.owner and op < 0.7:
            k = rng.choice(sorted(self.owner))
            name, kind = self.owner[k]
            self.edits[name] = [(n, self.block(k, kind)) if n == k else (n, b) for n, b in self.edits[name]]
            return name, f"regenerate {k} {kind}"
        free = [k for k in range(PROBES) if k not in self.owner]
        if not free:
            return None, None
        k, name = rng.choice(free), rng.choice(self.files)
        kind = rng.choice(["func", "func", "funcdata", "calls", "data", "ptrdata", "tls", "bss"])
        self.edits[name].append((k, self.block(k, kind)))
        self.owner[k] = (name, kind)
        return name, f"add {k} {kind}"


def verdict(stderr):
    if "bald: replace-link" in stderr:
        return "replace"
    if "bald: null-link" in stderr:
        return "null"
    if "bald: patch-link" in stderr:
        return "patch"
    return "full"


def main():
    parser = time_arguments(argparse.ArgumentParser(description=__doc__.split("\n")[0]))
    parser.add_argument("--bald", type=Path)
    parser.add_argument("--seed", type=int, default=random.randrange(1 << 20))
    parser.add_argument("--steps", type=int, default=None, help="edits (default 50, or unbounded with a time budget)")
    parser.add_argument("--cflags", default="-O2 -fPIE")
    parser.add_argument("--ldflags", default="-pie -Wl,--incremental")
    parser.add_argument("--driver", choices=["ld.bfd", "ld.lld"], default="ld.bfd")
    parser.add_argument("--cross", choices=["aarch64", "riscv64", "s390x"])
    parser.add_argument("--lua-src", type=Path)
    parser.add_argument("--work", type=Path, default=Path(os.environ.get("TMPDIR", "/tmp")) / "bald-fuzz-incremental-lua")
    args = resolve_seed(parser.parse_args())
    compiler = f"{args.cross}-linux-gnu-gcc" if args.cross else "gcc"
    require_tools(compiler, *([f"qemu-{args.cross}-static"] if args.cross else []))
    if args.lua_src is None:
        args.lua_src = find_lua()
    import time
    deadline = time.monotonic() + args.budget if args.budget else None
    steps = args.steps if args.steps is not None else (1 << 30 if deadline else 50)
    session = Session(args, (args.bald or default_bald()).resolve())
    print(f"seed {args.seed}; Lua {session.src}; work {session.work}", flush=True)
    for name in session.files:
        session.compile(name)
    result = session.sh(f"{session.cc} {args.cflags} -I{session.src} -c host.c -o host.o")
    if result.returncode or session.link("inc", True).returncode:
        raise SystemExit(f"initial build failed: {result.stderr[:500]}")
    replaced = False
    for step in range(steps):
        if deadline and time.monotonic() > deadline:
            break
        name, what = session.edit()
        if name is None:
            continue
        session.compile(name)
        incremental, scratch = session.link("inc", True), session.link("cold", False)
        if incremental.returncode or scratch.returncode:
            print(f"step {step} {name} {what}: link failed (incremental {incremental.returncode}, scratch {scratch.returncode})\n"
                  f"{incremental.stderr[:1500]}\n{scratch.stderr[:1500]}")
            return 1
        route = verdict(incremental.stderr)
        # In-place patches preserve a preceding re-place's layout until a full link.
        replaced = route == "replace" or route in ("null", "patch") and replaced
        strategy = "; ".join(line[6:90] for line in incremental.stderr.splitlines()
                             if any(k in line for k in ("re-place", "replace-link", "patch-link", "null-link", "declined")))
        print(step, name, what, "|", strategy[:200], flush=True)
        a, b = session.run("inc"), session.run("cold")
        if a[0] != 0 or b[0] != 0:
            print(f"step {step} {name} {what}: programs failed\nincremental {a}\nscratch {b}")
            return 1
        if a != b:
            print(f"step {step} {name} {what}: programs differ\nincremental {a}\nscratch {b}")
            return 1
        if route == "patch" and not replaced and (session.work / "inc").read_bytes() != (session.work / "cold").read_bytes():
            print(f"step {step} {name} {what}: patch-link output is not byte-identical to the scratch link")
            return 1
    print("ok", args.seed)
    shutil.rmtree(session.work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
