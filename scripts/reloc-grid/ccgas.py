#!/usr/bin/env python3
"""C compiler wrapper for start_<arch>.c where the harness needs GNU as:
`ccgas.py ARCH <cc arguments>` compiles with the architecture's clang to
assembly (-S), appends ARCH's EXTRA lines and assembles the result with the
grid's GNU as. sparc64: glibc's crt1.o names the thread register (an
undefined STT_REGISTER __thread_self), and clang drops `.register`. m68k and sh4: start_<arch>.c is assembly,
run through the C preprocessor (for -DSTATIC_START) instead of clang.
"""

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

CLANG = {"sparc64": ["clang", "--target=sparcv9-linux-gnu"]}
# Harnesses written in assembly (no usable C compiler: clang's m68k output
# does not assemble with GNU as, and clang has no SH): only preprocessed.
CPP_ONLY = {"m68k", "sh4"}
EXTRA = {"sparc64": "    .register %g7, __thread_self\n"}
# clang's PIC assembly needs gas in PIC mode (GOT22/GOT10, WPLT30, PC22/PC10).
AS_ARGS = {"sparc64": ["-K", "PIC"], "m68k": ["-m68020"]}


def main():
    arch, args = sys.argv[1], sys.argv[2:]
    out = args[args.index("-o") + 1]
    rest = [a for i, a in enumerate(args) if a != "-c" and a != "-o" and
            (i == 0 or args[i - 1] != "-o")]
    a = config.ARCHES[arch]
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(out))) as d:
        s = os.path.join(d, "start.s")
        if arch in CPP_ONLY:
            defs = [x for x in rest if x.startswith("-D")]
            src = [x for x in rest if x.endswith(".c")]
            subprocess.run(["cpp", "-P", "-x", "assembler-with-cpp", *defs, *src, "-o", s],
                           check=True)
        else:
            subprocess.run(CLANG[arch] + ["-S", "-fno-addrsig", *rest, "-o", s], check=True)
        with open(s, "a") as f:
            f.write(EXTRA.get(arch, ""))
        env = dict(os.environ, **(a.gnu_env() if a.gas[0].startswith(config.BINUTILS) else {}))
        subprocess.run(a.gas + AS_ARGS.get(arch, []) + [s, "-o", out], check=True, env=env)


if __name__ == "__main__":
    main()
