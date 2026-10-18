"""Native diagnostic workloads shared by A/B, standings, CPU and perf harnesses."""

import os

from bench_env import matching_files

BENCH = "/home/user/reference/bench"
MOLD_BUILD = "/home/user/reference/mold/build"
BALD = os.environ.get(
    "BALD",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "target/release/bald"),
)
MOLD = "/home/user/reference/mold/target/release/mold"


def reference_linkers(mold=MOLD):
    """Return the bald/wild/mold standings arms as command prefixes."""
    return {
        "bald": [BALD],
        "wild": [os.environ.get(
            "WILD", "/home/user/reference/wild/target/release/wild"
        )],
        "mold": [mold],
    }



def workload_command(linkers, linker, arguments, needs_entry, output):
    """Build a diagnostic arm, keeping the output override after response files."""
    base, _, threads = linker.partition("@")
    command = list(linkers[base])
    if threads:
        option = "thread-count" if base == "wild" else "threads"
        command.append(f"--{option}={threads}")
    if needs_entry and base != "bald":
        command += ["-e", "_start"]
    return command + arguments + ["-o", output]

def workloads(bench, mold_build, *, w10_rsp=None):
    """Return cwd, arguments, non-Bald entry flag, and exit code or 'version'."""
    musl = "/usr/lib/x86_64-linux-musl"
    w10_rsp = w10_rsp if w10_rsp is not None else f"{bench}/rgd/link.rsp"
    return {
        "musl": (
            bench, [f"{musl}/crt1.o", f"{bench}/musl/main.o", f"{musl}/libc.a"],
            False, 42,
        ),
        "w1": (
            f"{bench}/w1",
            matching_files(f"{bench}/w1", "s*.o") + [f"{bench}/w1/main.o"],
            True, 17,
        ),
        "w5": (
            f"{bench}/cpp-dbg",
            [f"{bench}/cpp-dbg/start.cpp.o"] + matching_files(f"{bench}/cpp-dbg", "tu*.cpp.o"),
            True, 26,
        ),
        "w6": (mold_build, [f"@{bench}/mold-link.rsp"], False, "version"),
        "w8": (mold_build, [f"@{bench}/mold-fs-link.rsp"], False, "version"),
        "w10": (bench, [f"@{w10_rsp}"], False, "version"),
    }
